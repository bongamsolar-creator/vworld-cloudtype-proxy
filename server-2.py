#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VWorld 프록시 서버 (클라우드타입 Cloudtype 배포용)

태양광 모듈 배치 앱이 브이월드(VWorld)를 부를 때, 브이월드 인증키를 대신 넣어 주는
중계 서버다. Cloudflare Worker 판(worker/src/index.js)과 같은 경로·같은 동작을 하며,
외부 패키지 없이 Python 표준 라이브러리만으로 동작한다.

환경변수
  VWORLD_KEY           (필수) 브이월드 인증키. 클라우드타입 대시보드의 환경변수로 넣는다.
                       코드·로그·응답 어디에도 원문이 남지 않는다.
  VWORLD_DOMAIN        (선택) 브이월드에 등록한 도메인(호스트만, 예: port-0-xxx.sel4.cloudtype.app).
                       비우면 요청의 Host 헤더를 쓴다.
  KEPCO_KEY            (선택) 한전(KEPCO) 선로용량 API 인증키. 비우면 /kepco 경로는 503.
                       코드·로그·응답 어디에도 원문이 남지 않는다.
  KEPCO_UPSTREAM_ORIGIN (선택, 기본 https://bigdata.kepco.co.kr) 한전 API 원본 주소. 코드 상수를 기본값으로 쓰고
                       환경변수로도 바꿀 수 있다(보통 비워 둔다).
  PORT                 (선택) 클라우드타입이 지정한 포트. 없으면 8080.
                       클라우드타입 배포 설정의 Port 번호와 같은 값이어야 한다.
  RATE_LIMIT_PER_MIN   (선택, 기본 300) IP당 1분 요청 한도.

허용 경로 (앱이 쓰는 것만)
  GET /                                                     동작 확인
  GET /health                                               동작 확인
  GET /req/address                                          주소→좌표 (지오코딩)
  GET /req/data                                             2D 데이터 GetFeature (지적도·용도지역)
  GET /ned/data/ladfrlList                                  토지임야목록 (토지대장 면적)
  GET /req/wmts/1.0.0/{layer}/{z}/{y}/{x}.{ext}             위성사진·하이브리드 타일
      layer: Base, white, midnight, Hybrid, Satellite / ext: png, jpeg, jpg
      (앱은 키를 경로에 넣지 않는다. 키는 서버가 경로에 채운다.)
  GET /kepco/dispersedGeneration.do                         한전 선로용량 (분산전원 계통연계)
      (앱이 보낸 apiKey는 버리고 서버의 KEPCO_KEY를 apiKey로 채운다.)

그 밖의 경로는 404, GET 외 메서드는 405(OPTIONS 제외)로 응답한다.
"""

import json
import os
import re
import ssl
import sys
import threading
import time
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

# ---------------------------------------------------------------------------
# 설정값
# ---------------------------------------------------------------------------

# 브이월드 원본 주소. 로컬 테스트(tests/test_local.py)에서만 가짜 서버 주소로 바꿔 끼운다.
UPSTREAM_ORIGIN = "https://api.vworld.kr"
# 한전 선로용량 API 원본 주소와 경로. 로컬 테스트에서만 가짜 서버 주소로 바꿔 끼운다.
KEPCO_UPSTREAM_ORIGIN = "https://bigdata.kepco.co.kr"
KEPCO_UPSTREAM_PATH = "/openapi/v1/dispersedGeneration.do"
KEPCO_PROXY_PATH = "/kepco/dispersedGeneration.do"
UPSTREAM_TIMEOUT_SEC = 20
MAX_UPSTREAM_BODY_BYTES = 16 * 1024 * 1024  # 16MB

DEFAULT_PORT = 8080
DEFAULT_RATE_LIMIT_PER_MIN = 300
RATE_WINDOW_SEC = 60
MAX_URL_LENGTH = 8192

# 그대로 api.vworld.kr로 넘기는 경로들 (쿼리 파라미터 보존, key/domain은 서버가 채움)
PASSTHROUGH_PATHS = frozenset({"/req/address", "/req/data", "/ned/data/ladfrlList"})

# WMTS 타일 경로: /req/wmts/1.0.0/{layer}/{z}/{y}/{x}.{ext}
WMTS_PATH_RE = re.compile(
    r"^/req/wmts/1\.0\.0/([A-Za-z]+)/(\d{1,2})/(\d{1,8})/(\d{1,8})\.(png|jpeg|jpg)$"
)
WMTS_LAYERS = frozenset({"Base", "white", "midnight", "Hybrid", "Satellite"})

FORWARDED_RESPONSE_HEADERS = (
    "Content-Type",
    "Cache-Control",
    "ETag",
    "Last-Modified",
    "Expires",
)

CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
}

_KEY_QUERY_RE = re.compile(r"([?&]key=)[^&\s\"'<>]*", re.IGNORECASE)
_API_KEY_QUERY_RE = re.compile(r"([?&]apiKey=)[^&\s\"'<>]*", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
_CHARSET_RE = re.compile(r"charset=([A-Za-z0-9._-]+)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# 환경변수
# ---------------------------------------------------------------------------

def get_key():
    return str(os.environ.get("VWORLD_KEY", "")).strip()


def get_kepco_key():
    return str(os.environ.get("KEPCO_KEY", "")).strip()


def get_kepco_upstream_origin():
    """한전 API 원본 주소. 환경변수 KEPCO_UPSTREAM_ORIGIN이 있으면 그것을, 없으면 상수를 쓴다."""
    value = str(os.environ.get("KEPCO_UPSTREAM_ORIGIN", "")).strip()
    return value or KEPCO_UPSTREAM_ORIGIN


def get_configured_domain():
    return str(os.environ.get("VWORLD_DOMAIN", "")).strip()


def rate_limit_per_min():
    raw = str(os.environ.get("RATE_LIMIT_PER_MIN", "")).strip()
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_RATE_LIMIT_PER_MIN
    return value if value > 0 else DEFAULT_RATE_LIMIT_PER_MIN


def resolve_port():
    raw = str(os.environ.get("PORT", "")).strip()
    try:
        port = int(raw)
    except ValueError:
        return DEFAULT_PORT
    return port if 1 <= port <= 65535 else DEFAULT_PORT


# ---------------------------------------------------------------------------
# 로그 / 키 마스킹
# ---------------------------------------------------------------------------

def mask_key(text, *keys):
    """문자열에 우연히 섞인 인증키(원문·URL 인코딩·key=/apiKey= 형태)를 ***로 가린다.

    keys에는 VWORLD_KEY, KEPCO_KEY 등 가릴 키를 여러 개 넘길 수 있다.
    """
    out = str(text)
    for key in keys:
        if not key:
            continue
        out = out.replace(key, "***")
        encoded = quote(key, safe="")
        if encoded and encoded != key:
            out = out.replace(encoded, "***")
    out = _KEY_QUERY_RE.sub(r"\1***", out)
    out = _API_KEY_QUERY_RE.sub(r"\1***", out)
    return out


def log_line(message):
    print(message, flush=True)


def safe_log(message, *keys):
    """키를 가린 뒤 한 줄 기록한다."""
    log_line(mask_key(message, *keys))


# ---------------------------------------------------------------------------
# 요청 해석 도움 함수
# ---------------------------------------------------------------------------

def normalize_domain(value):
    """'https://Host:port/' 같은 값을 'host' 형태로 다듬는다. 호스트로 볼 수 없으면 ''."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    text = re.sub(r"^https?://", "", text)
    text = text.split("/", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    if text.count(":") == 1:  # host:port
        text = text.split(":", 1)[0]
    text = text.rstrip(".")
    if not text or len(text) > 253 or not _DOMAIN_RE.match(text):
        return ""
    return text


def resolve_domain(host_header, configured):
    """VWORLD_DOMAIN이 있으면 그것을, 없으면 요청 Host 헤더를 쓴다."""
    domain = normalize_domain(configured)
    if domain:
        return domain
    return normalize_domain(host_header)


def client_ip(headers, client_address):
    forwarded = headers.get("X-Forwarded-For") or ""
    if forwarded.strip():
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    real_ip = (headers.get("X-Real-IP") or "").strip()
    if real_ip:
        return real_ip
    if client_address:
        return str(client_address[0])
    return "unknown"


def build_query_string(raw_query, key, domain):
    """클라이언트 쿼리를 보존하되 key/domain은 버리고 서버 값만 넣는다."""
    pairs = []
    for name, value in parse_qsl(raw_query or "", keep_blank_values=True):
        if name.lower() in ("key", "domain"):
            continue
        pairs.append((name, value))
    pairs.append(("key", key))
    if domain:
        pairs.append(("domain", domain))
    return urlencode(pairs)


def build_kepco_query_string(raw_query, api_key):
    """클라이언트 쿼리를 보존하되 apiKey는 버리고 서버의 KEPCO_KEY만 넣는다."""
    pairs = []
    for name, value in parse_qsl(raw_query or "", keep_blank_values=True):
        if name.lower() == "apikey":
            continue
        pairs.append((name, value))
    pairs.append(("apiKey", api_key))
    return urlencode(pairs)


def is_text_like(content_type):
    content_type = (content_type or "").lower()
    return (
        "json" in content_type
        or "text" in content_type
        or "xml" in content_type
        or "javascript" in content_type
        or content_type.startswith("application/x")
        or content_type == ""
    )


def charset_of(content_type):
    match = _CHARSET_RE.search(content_type or "")
    return match.group(1) if match else "utf-8"


class RateLimiter:
    """IP별 1분 요청 수 버킷. 프로세스 안에서만 세는 간단한 보호선."""

    def __init__(self):
        self._lock = threading.Lock()
        self._buckets = {}  # ip -> (count, reset_monotonic)

    def allow(self, ip, limit):
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.get(ip)
            if bucket is None or now >= bucket[1]:
                self._buckets[ip] = (1, now + RATE_WINDOW_SEC)
                if len(self._buckets) > 5000:
                    self._buckets = {
                        addr: value
                        for addr, value in self._buckets.items()
                        if now < value[1]
                    }
                    if len(self._buckets) > 5000:
                        self._buckets.clear()
                return True, max(0, limit - 1)
            count = bucket[0] + 1
            self._buckets[ip] = (count, bucket[1])
            return count <= limit, max(0, limit - count)


RATE_LIMITER = RateLimiter()


# ---------------------------------------------------------------------------
# 브이월드 업스트림 호출
# ---------------------------------------------------------------------------

class UpstreamFailure(Exception):
    """업스트림 응답을 그대로 전달할 수 없을 때(너무 큼 등)."""

    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


def parse_origin(origin):
    parts = urlsplit(origin)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("invalid upstream origin")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return parts.scheme, parts.hostname, port


def upstream_headers(domain):
    headers = {
        "Accept": "application/json, image/*, */*",
        "Accept-Encoding": "identity",
        "Connection": "close",
        "User-Agent": "vworld-proxy/1.0",
    }
    if domain:
        # 브이월드에 등록한 도메인으로 맞춘다.
        headers["Referer"] = "https://%s/" % domain
    return headers


def fetch_upstream(origin, target, headers):
    """
    브이월드로 GET 요청을 보내고 (status, forwarded_headers, body, is_redirect)를 돌려준다.
    리다이렉트는 따라가지 않는다(http.client는 자동으로 따라가지 않는다).
    """
    scheme, host, port = parse_origin(origin)
    if scheme == "https":
        conn = HTTPSConnection(
            host, port, timeout=UPSTREAM_TIMEOUT_SEC,
            context=ssl.create_default_context(),
        )
    else:
        conn = HTTPConnection(host, port, timeout=UPSTREAM_TIMEOUT_SEC)
    try:
        conn.request("GET", target, headers=headers)
        response = conn.getresponse()
        status = response.status

        forwarded = {}
        for name in FORWARDED_RESPONSE_HEADERS:
            value = response.getheader(name)
            if value:
                forwarded[name] = value

        if 300 <= status < 400:
            # 본문을 읽지 않고 연결을 닫는다.
            return status, forwarded, b"", True

        body = response.read(MAX_UPSTREAM_BODY_BYTES + 1)
        if len(body) > MAX_UPSTREAM_BODY_BYTES:
            raise UpstreamFailure("too_large")
        return status, forwarded, body, False
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# HTTP 핸들러
# ---------------------------------------------------------------------------

class VWorldProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "vworld-proxy"
    sys_version = ""

    # 기본 접근 로그는 요청 줄(쿼리 포함)을 그대로 남기므로 끈다.
    # 필요한 로그는 경로만, 키를 가려서 남긴다.
    def log_message(self, format, *args):  # noqa: A002
        return

    def version_string(self):
        return "vworld-proxy"

    # --- 응답 도우미 -------------------------------------------------------

    def _send_bytes(self, status, body, content_type=None, extra_headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        for name, value in CORS_HEADERS.items():
            self.send_header(name, value)
        if extra_headers:
            for name, value in extra_headers.items():
                if name.lower() in ("content-type", "content-length"):
                    continue
                if name.lower() in (key.lower() for key in CORS_HEADERS):
                    continue
                self.send_header(name, value)
        if content_type is not None:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, payload, status, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {"Cache-Control": "no-store"}
        if extra_headers:
            headers.update(extra_headers)
        self._send_bytes(status, body, "application/json; charset=utf-8", headers)

    def _send_no_content(self):
        self.send_response(204)
        for name, value in CORS_HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    # --- 메서드 ------------------------------------------------------------

    def do_OPTIONS(self):
        self._send_no_content()

    def do_GET(self):
        try:
            self._handle_get()
        except (BrokenPipeError, ConnectionResetError):
            # 클라이언트가 먼저 연결을 닫은 경우
            pass
        except Exception as exc:  # noqa: BLE001 - 마지막 안전망
            key = get_key()
            safe_log("unexpected error: %s" % _error_text(exc), key, get_kepco_key())
            try:
                self._send_json({"error": "internal_error"}, 500)
            except Exception:  # noqa: BLE001
                pass

    def _method_not_allowed(self):
        # 요청 본문을 읽지 않고 응답하므로, 남은 본문이 다음 요청으로 해석되지 않게 연결을 닫는다.
        self.close_connection = True
        self._send_json(
            {"error": "method_not_allowed"},
            405,
            {"Allow": "GET, OPTIONS", "Connection": "close"},
        )

    def do_HEAD(self):
        self._method_not_allowed()

    def do_POST(self):
        self._method_not_allowed()

    def do_PUT(self):
        self._method_not_allowed()

    def do_DELETE(self):
        self._method_not_allowed()

    def do_PATCH(self):
        self._method_not_allowed()

    # --- GET 처리 ----------------------------------------------------------

    def _handle_get(self):
        key = get_key()
        raw_target = self.path or "/"

        if len(raw_target) > MAX_URL_LENGTH:
            return self._send_json({"error": "url_too_long"}, 414)

        try:
            parts = urlsplit(raw_target)
            pathname = parts.path
        except ValueError:
            return self._send_json({"error": "not_found"}, 404)

        # 1) 동작 확인용 (비밀값은 내보내지 않는다)
        if pathname == "/" or pathname == "/health":
            return self._send_json(
                {
                    "ok": True,
                    "service": "vworld-proxy",
                    "keyConfigured": bool(key),
                    "kepcoKeyConfigured": bool(get_kepco_key()),
                },
                200,
            )

        # 2) IP당 요청 제한
        ip = client_ip(self.headers, self.client_address)
        allowed, _remaining = RATE_LIMITER.allow(ip, rate_limit_per_min())
        if not allowed:
            return self._send_json(
                {
                    "error": "rate_limited",
                    "message": "요청이 너무 많습니다. 잠시 후 다시 시도해주세요.",
                },
                429,
                {"Retry-After": str(RATE_WINDOW_SEC)},
            )

        # 3) 한전 선로용량 API 중계 (브이월드 키와 별개로 KEPCO_KEY를 쓴다)
        if pathname == KEPCO_PROXY_PATH:
            kepco_key = get_kepco_key()
            if not kepco_key:
                return self._send_json({"ok": False, "error": "KEPCO_KEY not configured"}, 503)
            query = build_kepco_query_string(parts.query, kepco_key)
            upstream_target = "%s?%s" % (KEPCO_UPSTREAM_PATH, query)
            # 로그에는 키가 들어가는 업스트림 주소를 찍지 않는다.
            safe_log("GET %s" % pathname, key, kepco_key)
            return self._proxy(
                upstream_target,
                "",
                kepco_key,
                is_tile=False,
                origin=get_kepco_upstream_origin(),
                extra_keys=(key,),
            )

        # 4) 키가 아직 없을 때 원인을 알려준다 (키 값 자체는 없으므로 노출 없음)
        if not key:
            return self._send_json(
                {
                    "error": "VWORLD_KEY_MISSING",
                    "message": "VWORLD_KEY 환경변수가 설정되지 않았습니다.",
                },
                500,
            )

        domain = resolve_domain(self.headers.get("Host"), get_configured_domain())

        # 5) WMTS 타일: /req/wmts/1.0.0/{layer}/{z}/{y}/{x}.{ext}
        wmts = WMTS_PATH_RE.match(pathname)
        if wmts:
            layer, z, y, x, ext = wmts.groups()
            if layer not in WMTS_LAYERS:
                return self._send_json({"error": "not_found"}, 404)
            tile_query = "?domain=%s" % quote(domain, safe="") if domain else ""
            upstream_target = (
                "/req/wmts/1.0.0/%s/%s/%s/%s/%s.%s%s"
                % (quote(key, safe=""), layer, z, y, x, ext, tile_query)
            )
            # 로그에는 키가 들어가는 업스트림 주소를 찍지 않는다.
            safe_log("GET %s (wmts %s)" % (pathname, layer), key)
            return self._proxy(upstream_target, domain, key, is_tile=True)

        # 6) 지오코딩 / 데이터 / 토지대장
        if pathname in PASSTHROUGH_PATHS:
            query = build_query_string(parts.query, key, domain)
            upstream_target = "%s?%s" % (pathname, query)
            safe_log("GET %s" % pathname, key)
            return self._proxy(upstream_target, domain, key, is_tile=False)

        return self._send_json({"error": "not_found"}, 404)

    def _proxy(self, upstream_target, domain, key, is_tile, origin=None, extra_keys=()):
        mask_keys = (key,) + tuple(extra_keys)
        try:
            status, forwarded, body, is_redirect = fetch_upstream(
                origin or UPSTREAM_ORIGIN, upstream_target, upstream_headers(domain)
            )
        except UpstreamFailure as exc:
            safe_log("upstream response too large: %s" % exc.kind, *mask_keys)
            return self._send_json({"error": "upstream_too_large"}, 502)
        except (OSError, HTTPException, ValueError) as exc:
            # 예외 메시지에 업스트림 주소(키 포함)가 섞일 수 있으므로 가린다.
            safe_log("upstream fetch error: %s" % _error_text(exc), *mask_keys)
            return self._send_json({"error": "upstream_unreachable"}, 502)

        if is_redirect:
            return self._send_json({"error": "upstream_redirect"}, 502)

        content_type = forwarded.pop("Content-Type", "") or ""

        if is_tile or not is_text_like(content_type):
            # 이미지 등 바이너리는 그대로 통과. 키가 본문에 섞일 수 없는 응답이다.
            out_type = content_type
            if not out_type:
                out_type = "application/octet-stream" if is_tile else "text/plain; charset=utf-8"
            return self._send_bytes(status, body, out_type, forwarded)

        # 텍스트 응답은 키가 섞여 돌아올 수 있으므로 가린 뒤 내보낸다.
        charset = charset_of(content_type)
        try:
            text = body.decode(charset, errors="replace")
        except LookupError:
            charset = "utf-8"
            text = body.decode("utf-8", errors="replace")
        text = mask_key(text, *mask_keys)
        try:
            out_body = text.encode(charset, errors="replace")
        except LookupError:
            charset = "utf-8"
            out_body = text.encode("utf-8", errors="replace")
        out_type = content_type or "text/plain; charset=utf-8"
        return self._send_bytes(status, out_body, out_type, forwarded)


def _error_text(exc):
    message = str(exc).strip()
    return message if message else exc.__class__.__name__


# ---------------------------------------------------------------------------
# 서버 시작
# ---------------------------------------------------------------------------

def make_server(host="0.0.0.0", port=None):
    """요청을 받을 서버 객체를 만든다(테스트에서도 쓴다)."""
    if port is None:
        port = resolve_port()
    server = ThreadingHTTPServer((host, port), VWorldProxyHandler)
    server.daemon_threads = True
    return server


def main():
    port = resolve_port()
    host = os.environ.get("HOST", "0.0.0.0").strip() or "0.0.0.0"
    server = make_server(host, port)
    key = get_key()
    kepco_key = get_kepco_key()
    domain = normalize_domain(get_configured_domain())
    log_line(
        "vworld-proxy listening on %s:%d (VWORLD_KEY %s, KEPCO_KEY %s, VWORLD_DOMAIN %s)"
        % (
            host,
            port,
            "set" if key else "NOT set",
            "set" if kepco_key else "NOT set",
            domain or "auto from Host",
        )
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
