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
  TOKEN_SECRET         (선택) 이용 토큰 HMAC-SHA256 서명 비밀값. 비어 있으면 토큰 검사 비활성화
                       (기존처럼 동작). 설정하면 /req/..., /ned/..., /kepco/... 요청에 유효한 이용 토큰이
                       필수다. 코드·로그·응답 어디에도 원문이 남지 않는다.
  ADMIN_PASSWORD       (선택) /admin 발급 페이지와 POST /admin/issue, POST /admin/stats 접근용
                       관리자 비밀번호. 비어 있으면 /admin 은 404 로 비활성화된다.
                       코드·로그·응답에 원문이 남지 않는다.
  SUPABASE_URL         (선택) Supabase 프로젝트 주소(예: https://xxxx.supabase.co).
  SUPABASE_SERVICE_ROLE_KEY (선택) Supabase 서비스 역할 키(service_role JWT 또는 sb_secret_...).
                       두 값이 모두 있으면 시공사 계정(accounts)과 발전소 목록(inverter_sites)을
                       Supabase REST(PostgREST)에 영구 저장한다. 비어 있으면 기존 data/*.json
                       파일에 저장한다. 키·URL 원문은 코드·로그·응답에 남지 않는다.
  REVOKED_TOKENS       (선택) 쉼표 구분 목록. 토큰 전체 또는 토큰 ID(6자)를 적으면 만료 전이라도
                       즉시 차단(403 TOKEN_REVOKED)한다.
  INVERTER_DATA_DIR    (선택) 신청 발전소 목록(inverter_sites.json)과 시공사 계정(accounts.json)을
                       저장할 폴더. 비우면 server.py 옆 ./data 폴더를 쓴다.
  WEB_DIR              (선택) Flutter 웹 빌드 결과 폴더(정적 웹 앱 호스팅). index.html이 있는
                       폴더여야 한다. 비우면 server.py 위치와 현재 작업 디렉토리 기준으로
                       ./web, ./build/web 중 index.html이 있는 폴더를 자동으로 고른다.
                       폴더가 없으면 웹 호스팅은 꺼지고 예전처럼 / 는 동작 확인 JSON을 돌려준다.

이용 토큰
  형식: AIN-{YYYYMMDD}-{ID}-{SIG}  (예: AIN-20270119-A1B2C3-9F8E7D6C5B4A)
    YYYYMMDD  만료일(KST 기준 그날 23:59:59까지 유효, 다음 날 00:00:00 KST부터 만료)
    ID        영숫자 6자
    SIG       HMAC-SHA256(TOKEN_SECRET, "{YYYYMMDD}:{ID}") 앞 12자리 대문자 hex
  전달: X-App-Token 헤더, Authorization: Bearer <token>, 쿼리 token=<token> 모두 허용.

시공사 계정 (2단계)
  - 계정은 data/accounts.json 에 보관한다(비밀번호는 pbkdf2_hmac('sha256') 해시+랜덤 salt, 평문 저장 없음).
  - POST /api/auth/login 성공 시 TOKEN_SECRET 으로 서명한 세션 토큰 acct_<b64payload>.<sig>(기본 30일)을 준다.
  - 일반 이용 토큰 자리에 acct_ 세션 토큰을 보내면, 서버가 계정 서명·만료·활성 여부와 계정에 연결된
    이용 토큰의 유효성(서명·만료·폐기)을 확인한다. 연결 토큰이 없거나 만료됐으면 403
    ACCOUNT_TOKEN_REQUIRED / ACCOUNT_TOKEN_EXPIRED / ACCOUNT_TOKEN_INVALID 로 거절한다.
    (이때 /api/auth/me 와 /api/auth/redeem-token 은 세션만 유효하면 계속 사용할 수 있다.)
  - 계정 세션으로 /api/inverter/sites 를 쓰면 발전소 목록을 account:<username> 키에 저장하므로,
    토큰이 만료됐다가 새 토큰으로 충전해도 기존 발전소 목록이 유지된다.
  - 일반 이용 토큰만 쓰는 기존 방식(무료체험 등)은 100% 그대로 동작한다.

허용 경로 (앱이 쓰는 것만)
  GET /                                                     웹 앱 index.html (웹 폴더가 없으면 동작 확인 JSON)
  GET /health                                               동작 확인
  GET /<파일> (HEAD 가능)                                  웹 앱 정적 파일 (웹 폴더가 있을 때, 기존 API 경로 제외)
  GET /token/check                                          이용 토큰 유효성 확인
  GET /admin                                                이용 토큰 발급·접속 현황 페이지(한국어 HTML)
  POST /admin/issue                                         이용 토큰 발급(JSON/form, 관리자 비밀번호 필요)
  POST /admin/stats                                         접속 현황 조회(JSON, 관리자 비밀번호 필요)
  POST /admin/accounts/list                                 시공사 계정 목록(관리자 비밀번호 필요)
  POST /admin/accounts/create                               시공사 계정 생성(관리자 비밀번호 필요)
  POST /admin/accounts/update                               시공사 계정 수정·토큰 연결·비번·활성(관리자 비밀번호 필요)
  POST /admin/accounts/delete                               시공사 계정 삭제(관리자 비밀번호 필요)
  POST /api/auth/register                                   자체 회원가입(관리자 토큰 발급 대기 계정 생성 · 자동 체험 토큰 없음)
                                                            별칭: /api/account/register, /account/register
  POST /api/auth/login                                      시공사 계정 로그인(계정 세션 토큰 발급)
  GET  /api/auth/me                                         로그인한 시공사 계정·연결 토큰 상태
  POST /api/auth/redeem-token                               로그인한 계정에 이용 토큰 등록/충전
  GET /monitor                                              솔라뷰(SolarView) 전용 모니터링 웹 앱(한국어 HTML, 외부 CDN 없음)
  GET /monitor/manifest.webmanifest                         솔라뷰 PWA 웹 앱 매니페스트(갤럭시 Chrome · 아이폰 Safari 홈 화면 설치)
  GET /monitor/sw.js                                        솔라뷰 PWA 서비스 워커(최소 핸들러 · /api/·/admin·인증 비캐시)
  GET /monitor/icon-192.png                                 솔라뷰 PWA 아이콘 192×192 PNG(내장)
  GET /monitor/icon-512.png                                 솔라뷰 PWA 아이콘 512×512 PNG(any·maskable 내장)
  GET /monitor/apple-touch-icon.png                         솔라뷰 아이폰 홈 화면 아이콘 180×180 PNG(내장)
  POST /api/solarview/auth/signup                           솔라뷰 회원가입(승인 대기(비활성) 등록 · 설계 앱 토큰 불필요)
  POST /api/solarview/auth/login                            솔라뷰 로그인(sv_ 세션 토큰 30일)
  POST /api/solarview/auth/logout                           솔라뷰 로그아웃(클라이언트 세션 폐기 안내)
  GET  /api/solarview/auth/me                               솔라뷰 로그인 회원 정보
  GET/POST/DELETE /api/solarview/sites                      솔라뷰 계정별 발전소 목록 CRUD(sv_ 세션 인증)
  POST /api/solarview/query                                 솔라뷰 인버터 조회 중계(sv_ 세션 인증 · 기존 inverter_query 재사용)
  POST /admin/solarview/list                                솔라뷰 회원 목록(관리자 비밀번호 필요)
  POST /admin/solarview/update                              솔라뷰 회원 활성/비활성 토글(관리자 비밀번호 필요)
  POST /admin/solarview/sites                               솔라뷰 회원 등록 발전소 목록(관리자 비밀번호 필요 · 읽기 전용)
  POST /admin/solarview/sites/save                          솔라뷰 회원 발전소 1개 추가·수정(관리자 비밀번호 필요 · 관리자 A/S용 · SMA 빈 비밀번호는 기존 유지)
  POST /admin/solarview/sites/delete                        솔라뷰 회원 발전소 1개 삭제(관리자 비밀번호 필요 · siteId)
  POST /admin/solarview/query                               솔라뷰 회원 등록 발전소 실시간 조회(관리자 비밀번호 필요 · 읽기 전용 · 기존 inverter_query 재사용)
  POST /admin/solarview/subscription                        솔라뷰 회원 이용 만료일 1년 연장·지정·해제(관리자 비밀번호 필요 · 연납 요금 계산)
      · 만료일이 지난 회원의 솔라뷰 로그인·이용(me·sites·query)은 403 SUBSCRIPTION_EXPIRED 로 차단된다.
      · 만료일 미설정 회원은 기존처럼 무제한(기존 회원 호환)이다.
  POST /admin/solarview/delete                              솔라뷰 회원 영구 삭제(관리자 비밀번호 필요 · 발전소·세션·만료일·동의 함께 삭제 · 복구 불가)
  GET /req/address                                          주소→좌표 (지오코딩)
  GET /req/data                                             2D 데이터 GetFeature (지적도·용도지역)
  GET /ned/data/ladfrlList                                  토지임야목록 (토지대장 면적)
  GET /req/wmts/1.0.0/{layer}/{z}/{y}/{x}.{ext}             위성사진·하이브리드 타일
      layer: Base, white, midnight, Hybrid, Satellite / ext: png, jpeg, jpg
      (앱은 키를 경로에 넣지 않는다. 키는 서버가 경로에 채운다.)
  GET /kepco/dispersedGeneration.do                         한전 선로용량 (분산전원 계통연계)
      (앱이 보낸 apiKey는 버리고 서버의 KEPCO_KEY를 apiKey로 채운다.)
  GET /api/inverter/sites                                   토큰별 등록 발전소 목록 조회 (이용 토큰 인증)
  POST /api/inverter/sites                                  토큰별 등록 발전소 목록 저장 (이용 토큰 인증)
  POST /api/inverter/query                                  인버터 조회 중계 (KACO WMS · SMA Sunny WebBox · 현대/Chint CPS Modbus · 금비전자/REMS 표준, 이용 토큰 인증)
      · 조회 전용 화이트리스트, SSRF(사설·내부망 IP) 차단, 20초 메모리 캐시(force 시 우회)
      · hyundaiChint: Chint/CPS 403X Modbus FC04(Read Input Registers) 읽기 전용(쓰기 없음)
      · rems: 금비전자 등 국내 REMS(신재생에너지 표준 프로토콜 v1.3) 상태 요청(7E 국번 01 CRC → 7E 국번 02 00 1A 26B CRC) 읽기 전용
  GET /api/market/smp-rec                                   KPX 육지 SMP 평균가 · REC 현물 평균가·종가·거래량 (시장 시세 중계)
      · 별칭 /market/smp-rec · 1시간 메모리 캐시 · refresh=1 시 강제 갱신(최소 60초 간격)
      · TOKEN_SECRET 설정 시 다른 보호 API 와 같이 이용 토큰(또는 계정 세션) 필요
  GET /api/market/solar-hours?lat=..&lon=..                  NASA POWER 연평균 일사량 → 일발전시간(h/일) (일사량 중계)
      · 별칭 /market/solar-hours · 0.1° 격자 24시간 메모리 캐시
      · 일발전시간 = PSH(kWh/㎡·일) × 경사보정 1.15 × 성능비 PR 0.80

그 밖의 경로는 404, GET 외 메서드는 405(OPTIONS 제외, /admin/* · /api/auth/* · /api/inverter/* · /api/solarview/* POST 와 DELETE /api/solarview/sites 만 예외)로 응답한다.
접속 현황은 서버 메모리에만 쌓이며(서버 재시작 시 초기화), 관리자 비밀번호를 확인한 응답에만 담는다.
웹 폴더가 있으면 GET·HEAD로 정적 웹 앱 파일을 서빙한다(웹 폴더 바깥은 경로 탈출 차단).
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import shutil
import socket
import ssl
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from email.utils import formatdate
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, quote, quote_plus, unquote, urlencode, urlsplit
from xml.sax.saxutils import escape as xml_escape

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

# 시장 시세·일사량 중계 (KPX SMP/REC 현물시장 · NASA POWER 일사량)
# 로컬 테스트(tests/test_local.py)에서만 아래 URL 들을 가짜 서버 주소로 바꿔 끼운다.
KPX_SMP_URL = "https://kpx.or.kr/smpInland.es?device=mbl&mid=a30301000000"
KPX_REC_URL = "https://www.kpx.or.kr/recToday.es?device=mbl&mid=a30401000000"
NASA_POWER_CLIMATOLOGY_URL = "https://power.larc.nasa.gov/api/temporal/climatology/point"
MARKET_FETCH_TIMEOUT_SEC = 8
MARKET_MAX_RESPONSE_BYTES = 1024 * 1024  # 1MB
MARKET_SMP_REC_CACHE_TTL_SEC = 3600      # SMP·REC 시세 캐시 1시간
MARKET_SOLAR_CACHE_TTL_SEC = 86400       # NASA 일사량 캐시 24시간(0.1° 격자)
MARKET_MIN_REFRESH_INTERVAL_SEC = 60     # refresh=1 이어도 이 간격 안에는 캐시를 돌려준다
MARKET_CACHE_MAX_ENTRIES = 256
# 일발전시간(h/일) = NASA 연평균 수평면 일사량 PSH(kWh/㎡·일) × 경사보정 × 성능비(PR)
# 경사보정 1.15: 대한민국 최적 고정경사(약 30~35°)에서 수평면 대비 연간 일사량 증가분
MARKET_SOLAR_TILT_GAIN = 1.15
MARKET_SOLAR_PR = 0.80
MARKET_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0 Safari/537.36"
)

DEFAULT_PORT = 8080
DEFAULT_RATE_LIMIT_PER_MIN = 300
RATE_WINDOW_SEC = 60
MAX_URL_LENGTH = 8192

# 그대로 api.vworld.kr로 넘기는 경로들 (쿼리 파라미터 보존, key/domain은 서버가 채움)
PASSTHROUGH_PATHS = frozenset({"/req/address", "/req/data", "/ned/data/ladfrlList"})

# 이용 토큰 / 관리자 경로
TOKEN_CHECK_PATH = "/token/check"
ADMIN_PAGE_PATH = "/admin"
ADMIN_ISSUE_PATH = "/admin/issue"
ADMIN_STATS_PATH = "/admin/stats"
ADMIN_ACCOUNTS_LIST_PATH = "/admin/accounts/list"
ADMIN_ACCOUNTS_CREATE_PATH = "/admin/accounts/create"
ADMIN_ACCOUNTS_UPDATE_PATH = "/admin/accounts/update"
ADMIN_ACCOUNTS_DELETE_PATH = "/admin/accounts/delete"
ADMIN_ACCOUNTS_PATHS = frozenset({
    ADMIN_ACCOUNTS_LIST_PATH,
    ADMIN_ACCOUNTS_CREATE_PATH,
    ADMIN_ACCOUNTS_UPDATE_PATH,
    ADMIN_ACCOUNTS_DELETE_PATH,
})
# 솔라뷰(SolarView) 회원 관리(관리자 페이지 섹션 전용)
ADMIN_SOLARVIEW_LIST_PATH = "/admin/solarview/list"
ADMIN_SOLARVIEW_UPDATE_PATH = "/admin/solarview/update"
# 발전소 열람(등록 목록·실시간 조회)과 관리자 A/S용 추가·수정·삭제 — 관리자 비밀번호 필수.
ADMIN_SOLARVIEW_SITES_PATH = "/admin/solarview/sites"
ADMIN_SOLARVIEW_SITES_SAVE_PATH = "/admin/solarview/sites/save"
ADMIN_SOLARVIEW_SITES_DELETE_PATH = "/admin/solarview/sites/delete"
ADMIN_SOLARVIEW_QUERY_PATH = "/admin/solarview/query"
# 솔라뷰 회원 이용 만료일(연납 구독) 1년 연장·지정·해제 — 관리자 비밀번호 필수
ADMIN_SOLARVIEW_SUBSCRIPTION_PATH = "/admin/solarview/subscription"
# 솔라뷰 회원 영구 삭제(등록 발전소·세션·만료일·동의 함께 삭제) — 관리자 비밀번호 필수
ADMIN_SOLARVIEW_DELETE_PATH = "/admin/solarview/delete"
ADMIN_SOLARVIEW_PATHS = frozenset({
    ADMIN_SOLARVIEW_LIST_PATH,
    ADMIN_SOLARVIEW_UPDATE_PATH,
    ADMIN_SOLARVIEW_SITES_PATH,
    ADMIN_SOLARVIEW_SITES_SAVE_PATH,
    ADMIN_SOLARVIEW_SITES_DELETE_PATH,
    ADMIN_SOLARVIEW_QUERY_PATH,
    ADMIN_SOLARVIEW_SUBSCRIPTION_PATH,
    ADMIN_SOLARVIEW_DELETE_PATH,
})
ADMIN_POST_PATHS = (
    frozenset({ADMIN_ISSUE_PATH, ADMIN_STATS_PATH}) | ADMIN_ACCOUNTS_PATHS | ADMIN_SOLARVIEW_PATHS
)

# 시공사 계정 로그인 / 이용 토큰 충전 (2단계)
AUTH_LOGIN_PATH = "/api/auth/login"
AUTH_ME_PATH = "/api/auth/me"
AUTH_REDEEM_PATH = "/api/auth/redeem-token"
# 자체 회원가입 — 주 경로는 로그인과 같은 /api/auth/register, 별칭 경로도 받는다.
AUTH_REGISTER_PATH = "/api/auth/register"
AUTH_REGISTER_ALIAS_PATHS = frozenset({"/api/account/register", "/account/register"})
AUTH_REGISTER_PATHS = frozenset({AUTH_REGISTER_PATH}) | AUTH_REGISTER_ALIAS_PATHS
AUTH_POST_PATHS = frozenset({AUTH_LOGIN_PATH, AUTH_REDEEM_PATH}) | AUTH_REGISTER_PATHS
KST = timezone(timedelta(hours=9))
TOKEN_PREFIX = "AIN"
TOKEN_ID_LENGTH = 6
TOKEN_SIG_LENGTH = 12
TOKEN_ID_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
TOKEN_RE = re.compile(r"^AIN-(\d{8})-([A-Za-z0-9]{6})-([0-9A-Fa-f]{12})$")
TOKEN_ERROR_MESSAGES = {
    "TOKEN_REQUIRED": "이용 토큰이 필요합니다. 앱 설정에서 이용 토큰을 입력해주세요.",
    "TOKEN_INVALID": "이용 토큰이 올바르지 않습니다.",
    "TOKEN_EXPIRED": "이용 기간이 만료되었습니다.",
    "TOKEN_REVOKED": "사용이 중지된 이용 토큰입니다.",
}
MAX_ADMIN_BODY_BYTES = 16 * 1024
ACCOUNT_SESSION_PREFIX = "acct_"
ACCOUNT_SESSION_SIG_LENGTH = 32
ACCOUNT_SESSION_DAYS = 30
ACCOUNT_SESSION_RE = re.compile(r"^acct_[A-Za-z0-9_-]+\.[0-9A-Fa-f]{32}$")
_ACCOUNT_SESSION_TEXT_RE = re.compile(r"acct_[A-Za-z0-9_-]+\.[0-9A-Fa-f]{32}")
ACCOUNT_USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")
ACCOUNT_PBKDF2_ITERATIONS = 100000
ACCOUNT_PASSWORD_SALT_BYTES = 16
ACCOUNT_PASSWORD_HASH_PREFIX = "pbkdf2_sha256"
ACCOUNT_MIN_PASSWORD_LENGTH = 4
ACCOUNT_MAX_PASSWORD_LENGTH = 128
ACCOUNT_MAX_DISPLAY_NAME_LENGTH = 60
# 자체 회원가입 규칙(로그인 계정 생성보다 비밀번호를 더 엄격하게)
ACCOUNT_SIGNUP_MIN_PASSWORD_LENGTH = 6
ACCOUNT_MAX_EMAIL_LENGTH = 254
ACCOUNT_MAX_PHONE_LENGTH = 30
ACCOUNT_EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+$")
REGISTER_RATE_LIMIT_MAX = 10
REGISTER_RATE_WINDOW_SEC = 600
ACCOUNT_ERROR_MESSAGES = {
    "ACCOUNT_SESSION_REQUIRED": "시공사 계정 로그인이 필요합니다. 시공사 로그인으로 다시 로그인해주세요.",
    "ACCOUNT_SESSION_INVALID": "로그인 정보가 올바르지 않습니다. 다시 로그인해주세요.",
    "ACCOUNT_SESSION_EXPIRED": "로그인 기간이 만료되었습니다. 다시 로그인해주세요.",
    "ACCOUNT_INACTIVE": "비활성화된 계정입니다. 관리자에게 문의해주세요.",
    "ACCOUNT_INVALID_CREDENTIALS": "아이디 또는 비밀번호가 올바르지 않습니다.",
    "ACCOUNT_TOKEN_REQUIRED": "계정에 연결된 이용 토큰이 없습니다. 이용 토큰을 등록해주세요.",
    "ACCOUNT_TOKEN_EXPIRED": "계정에 연결된 이용 토큰이 만료되었습니다. 새 이용 토큰을 충전해주세요.",
    "ACCOUNT_TOKEN_INVALID": "계정에 연결된 이용 토큰이 유효하지 않습니다. 새 이용 토큰을 충전해주세요.",
    "INVALID_DISPLAY_NAME": "업체명(또는 담당자명)을 입력해주세요.",
    "INVALID_EMAIL": "이메일 형식이 올바르지 않습니다.",
    "INVALID_PHONE": "연락처는 %d자 이하로 입력해주세요." % ACCOUNT_MAX_PHONE_LENGTH,
    "TERMS_NOT_AGREED": "이용약관 및 개인정보 수집·이용에 동의해주세요.",
    "EMAIL_EXISTS": "이미 가입된 이메일입니다.",
    "STORAGE_ERROR": "저장소에 연결하지 못했습니다. 잠시 후 다시 시도해주세요.",
}
ACCOUNT_TOKEN_STATUS_LABELS = {
    "valid": "유효",
    "missing": "토큰 없음",
    "expired": "만료됨",
    "invalid": "유효하지 않음",
}
MAX_TOKEN_DAYS = 3650

# 솔라뷰(SolarView) 전용 모니터링 서비스 — 설계 앱 계정·토큰과 분리된 sv_ 세션 네임스페이스
SOLARVIEW_PAGE_PATH = "/monitor"
SOLARVIEW_SIGNUP_PATH = "/api/solarview/auth/signup"
SOLARVIEW_LOGIN_PATH = "/api/solarview/auth/login"
SOLARVIEW_LOGOUT_PATH = "/api/solarview/auth/logout"
SOLARVIEW_ME_PATH = "/api/solarview/auth/me"
SOLARVIEW_SITES_PATH = "/api/solarview/sites"
SOLARVIEW_QUERY_PATH = "/api/solarview/query"
# 솔라뷰 PWA(갤럭시 Android Chrome · 아이폰 iOS Safari 홈 화면 설치) — 외부 파일 없이 server.py 내장 서빙
SOLARVIEW_MANIFEST_PATH = "/monitor/manifest.webmanifest"
SOLARVIEW_SW_PATH = "/monitor/sw.js"
SOLARVIEW_ICON_192_PATH = "/monitor/icon-192.png"
SOLARVIEW_ICON_512_PATH = "/monitor/icon-512.png"
SOLARVIEW_APPLE_TOUCH_ICON_PATH = "/monitor/apple-touch-icon.png"
SOLARVIEW_PWA_ICON_PATHS = frozenset({
    SOLARVIEW_ICON_192_PATH,
    SOLARVIEW_ICON_512_PATH,
    SOLARVIEW_APPLE_TOUCH_ICON_PATH,
})
SOLARVIEW_PWA_THEME_COLOR = "#08131f"
SOLARVIEW_PWA_ICON_CACHE_CONTROL = "public, max-age=86400"
SOLARVIEW_AUTH_POST_PATHS = frozenset({
    SOLARVIEW_SIGNUP_PATH,
    SOLARVIEW_LOGIN_PATH,
    SOLARVIEW_LOGOUT_PATH,
})
SOLARVIEW_POST_PATHS = frozenset({SOLARVIEW_SITES_PATH, SOLARVIEW_QUERY_PATH}) | SOLARVIEW_AUTH_POST_PATHS
SOLARVIEW_SESSION_PREFIX = "sv_"
SOLARVIEW_SESSION_SIG_LENGTH = 32
SOLARVIEW_SESSION_DAYS = 30
SOLARVIEW_SESSION_RE = re.compile(r"^sv_[A-Za-z0-9_-]+\.[0-9A-Fa-f]{32}$")
# 솔라뷰 기본 등록 한도 — 같은 사업주 발전소 5개소까지 기본 제공(6개 이상 다개소·대행 관리는 별도 문의).
# 설계 앱 이용 토큰 API 의 INVERTER_MAX_SITES(50)와 별도 상수라 그쪽 동작은 바뀌지 않는다.
SOLARVIEW_MAX_SITES = 5
SOLARVIEW_TOO_MANY_SITES_MESSAGE = "기본 한도(5개)를 초과했습니다. 6개 이상 다개소·대행 관리는 아인에너지로 문의해 주세요."
SOLARVIEW_ERROR_MESSAGES = {
    "INVALID_USERNAME": "아이디는 영문 소문자·숫자·_·-·. 로 된 3~32자여야 합니다.",
    "INVALID_PASSWORD": "비밀번호는 %d자 이상 %d자 이하여야 합니다." % (
        ACCOUNT_SIGNUP_MIN_PASSWORD_LENGTH,
        ACCOUNT_MAX_PASSWORD_LENGTH,
    ),
    "INVALID_DISPLAY_NAME": "이름을 입력해주세요.",
    "INVALID_PHONE": "연락처는 %d자 이하로 입력해주세요." % ACCOUNT_MAX_PHONE_LENGTH,
    "USER_EXISTS": "이미 가입된 아이디입니다.",
    "INVALID_CREDENTIALS": "아이디 또는 비밀번호가 올바르지 않습니다.",
    "USER_INACTIVE": "관리자 승인 대기 중이거나 비활성화된 계정입니다. 입금 확인 후 이용해 주세요.",
    "USER_NOT_FOUND": "솔라뷰 회원을 찾을 수 없습니다.",
    "TERMS_NOT_AGREED": ACCOUNT_ERROR_MESSAGES["TERMS_NOT_AGREED"],
    "SESSION_REQUIRED": "솔라뷰 로그인이 필요합니다. 다시 로그인해주세요.",
    "SESSION_INVALID": "로그인 정보가 올바르지 않습니다. 다시 로그인해주세요.",
    "SESSION_EXPIRED": "로그인 기간이 만료되었습니다. 다시 로그인해주세요.",
    "INVALID_REQUEST": "요청 형식이 올바르지 않습니다.",
    "INVALID_SITE": "발전소 항목이 올바르지 않습니다.",
    "SITE_NOT_FOUND": "해당 발전소를 찾을 수 없습니다.",
    "TOO_MANY_SITES": SOLARVIEW_TOO_MANY_SITES_MESSAGE,
    "SUBSCRIPTION_EXPIRED": "이용 기간이 만료되었습니다. 아인에너지로 연장 문의해주세요.",
    "INVALID_DATE": "만료일은 YYYY-MM-DD 형식의 올바른 날짜여야 합니다.",
    "STORAGE_ERROR": "저장소에 연결하지 못했습니다. 잠시 후 다시 시도해주세요.",
}

# Supabase REST(PostgREST) 영구 저장 — 표준 라이브러리 urllib만 쓴다.
SUPABASE_TIMEOUT_SEC = 8
SUPABASE_MAX_RESPONSE_BYTES = 4 * 1024 * 1024

# 접속 현황 통계(메모리 전용) 보관 상한
RECENT_ACTIVITY_MAX = 30      # 최근 활동 로그 보관 건수
MAX_TRACKED_TOKENS = 500      # 토큰별 사용 현황에 기록할 토큰 최대 수
MAX_TRACKED_IPS = 2000        # 고유 접속 IP 최대 보관 수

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

# ---------------------------------------------------------------------------
# 정적 웹 앱 호스팅 (Flutter 웹 빌드 결과)
# ---------------------------------------------------------------------------

# server.py가 있는 폴더. 아래 자동 탐색의 기준 중 하나다(테스트에서 임시 폴더로 바꿔 끼운다).
SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
# 자동 탐색 시 server.py 폴더와 현재 작업 디렉토리 아래에서 차례로 찾는 하위 경로
WEB_DIR_SUBPATHS = ("web", os.path.join("build", "web"))
# 새 버전 배포 시 브라우저에 즉시 반영되도록 캐시하지 않는 파일들
NO_CACHE_STATIC_NAMES = frozenset(
    {"index.html", "flutter_bootstrap.js", "flutter_service_worker.js", "version.json"}
)
# 그 밖의 정적 파일 캐시 헤더
STATIC_CACHE_CONTROL = "public, max-age=3600"
NO_CACHE_CACHE_CONTROL = "no-cache"
# 웹 앱 정적 파일 MIME 타입 (Flutter Web + CanvasKit 포함). 표에 없으면 mimetypes로 보완한다.
STATIC_MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".cjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".map": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".wasm": "application/wasm",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".bmp": "image/bmp",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".ttf": "font/ttf",
    ".otf": "font/otf",
    ".eot": "application/vnd.ms-fontobject",
    ".txt": "text/plain; charset=utf-8",
    ".xml": "application/xml; charset=utf-8",
    ".bin": "application/octet-stream",
    ".symbols": "application/octet-stream",
    ".mp3": "audio/mpeg",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".pdf": "application/pdf",
}
# 기존 API 경로가 쓰는 첫 경로 조각. 이 아래 경로는 정적 파일로 넘기지 않고 기존처럼 404(또는 해당 응답)로 둔다.
API_PATH_FIRST_SEGMENTS = frozenset({"req", "ned", "kepco", "admin", "token", "health", "api", "market"})

CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-App-Token, Authorization",
    "Access-Control-Max-Age": "86400",
}

_KEY_QUERY_RE = re.compile(r"([?&]key=)[^&\s\"'<>]*", re.IGNORECASE)
_API_KEY_QUERY_RE = re.compile(r"([?&]apiKey=)[^&\s\"'<>]*", re.IGNORECASE)
_TOKEN_QUERY_RE = re.compile(r"([?&]token=)[^&\s\"'<>]*", re.IGNORECASE)
_AIN_TOKEN_RE = re.compile(r"AIN-\d{8}-[A-Za-z0-9]{6}-[0-9A-Fa-f]{12}")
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


def get_token_secret():
    return str(os.environ.get("TOKEN_SECRET", "")).strip()


def get_admin_password():
    return str(os.environ.get("ADMIN_PASSWORD", "")).strip()


def get_supabase_url():
    return str(os.environ.get("SUPABASE_URL", "")).strip().rstrip("/")


def get_supabase_service_key():
    return str(os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")).strip()


def supabase_configured():
    """SUPABASE_URL 과 SUPABASE_SERVICE_ROLE_KEY 가 모두 있으면 Supabase 저장소를 쓴다."""
    return bool(get_supabase_url() and get_supabase_service_key())


def get_revoked_tokens():
    raw = str(os.environ.get("REVOKED_TOKENS", ""))
    return [part.strip() for part in raw.split(",") if part.strip()]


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
# 웹 빌드 디렉토리 탐색 / 정적 파일 도우미
# ---------------------------------------------------------------------------

def get_web_dir_env():
    return str(os.environ.get("WEB_DIR", "")).strip()


def _usable_web_dir(path):
    """폴더가 있고 index.html이 들어 있으면 실제 경로(심볼릭 링크 해제)를, 아니면 None."""
    try:
        real = os.path.realpath(path)
    except OSError:
        return None
    if os.path.isdir(real) and os.path.isfile(os.path.join(real, "index.html")):
        return real
    return None


def find_web_dir():
    """정적 웹 앱 호스팅에 쓸 폴더를 찾는다. 없으면 None.

    WEB_DIR 환경변수가 있으면 그 폴더만 본다(우선 사용). 없으면 server.py 폴더와 현재 작업
    디렉토리 기준으로 ./web, ./build/web 중 index.html이 있는 폴더를 고른다.
    """
    explicit = get_web_dir_env()
    if explicit:
        path = os.path.expanduser(explicit)
        if not os.path.isabs(path):
            path = os.path.join(os.getcwd(), path)
        return _usable_web_dir(path)
    for base in (SERVER_DIR, os.getcwd()):
        for sub in WEB_DIR_SUBPATHS:
            found = _usable_web_dir(os.path.join(base, sub))
            if found:
                return found
    return None


def is_api_path_first_segment(pathname):
    """기존 API 라우트가 쓰는 첫 경로 조각(/req, /ned, /kepco, /admin, /token, /health 등)인지."""
    first = str(pathname or "").lstrip("/").split("/", 1)[0]
    return first in API_PATH_FIRST_SEGMENTS


def static_content_type(path):
    name = os.path.basename(str(path))
    ext = os.path.splitext(name)[1].lower()
    if ext in STATIC_MIME_TYPES:
        return STATIC_MIME_TYPES[ext]
    guessed, _encoding = mimetypes.guess_type(name)
    if guessed:
        if guessed.startswith("text/") and "charset" not in guessed:
            return guessed + "; charset=utf-8"
        return guessed
    return "application/octet-stream"


def static_cache_control(path):
    if os.path.basename(str(path)) in NO_CACHE_STATIC_NAMES:
        return NO_CACHE_CACHE_CONTROL
    return STATIC_CACHE_CONTROL


def _resolve_inside(base, target):
    """target을 Path.resolve()한 결과가 base(웹 디렉토리) 안이면 그 Path를, 바깥이면 None."""
    try:
        resolved = Path(target).resolve()
        resolved.relative_to(base)
    except (OSError, RuntimeError, ValueError):
        return None
    return resolved


def health_payload():
    """동작 확인 응답(비밀값은 넣지 않는다)."""
    supa = supabase_configured()
    return {
        "ok": True,
        "service": "vworld-proxy",
        "keyConfigured": bool(get_key()),
        "kepcoKeyConfigured": bool(get_kepco_key()),
        "tokenRequired": bool(get_token_secret()),
        "adminConfigured": bool(get_admin_password()),
        "webConfigured": bool(find_web_dir()),
        "storage": "supabase" if supa else "file",
        "supabaseConfigured": supa,
    }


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
    out = _TOKEN_QUERY_RE.sub(r"\1***", out)
    out = _AIN_TOKEN_RE.sub("AIN-***", out)
    out = _ACCOUNT_SESSION_TEXT_RE.sub("acct_***", out)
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
    """클라이언트 쿼리를 보존하되 key/domain/token은 버리고 서버 값만 넣는다."""
    pairs = []
    for name, value in parse_qsl(raw_query or "", keep_blank_values=True):
        if name.lower() in ("key", "domain", "token"):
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
        if name.lower() in ("apikey", "token"):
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


class RegisterRateLimiter:
    """회원가입 시도 IP별 제한(기본 10분에 10회). 프로세스 메모리에서만 센다."""

    def __init__(self, max_attempts=REGISTER_RATE_LIMIT_MAX, window_sec=REGISTER_RATE_WINDOW_SEC):
        self._lock = threading.Lock()
        self._attempts = {}  # ip -> deque[monotonic]
        self.max_attempts = max_attempts
        self.window_sec = window_sec

    def allow(self, ip):
        """(허용 여부, 남은 대기 초)."""
        now = time.monotonic()
        cutoff = now - self.window_sec
        key = str(ip or "unknown")
        with self._lock:
            bucket = self._attempts.get(key)
            if bucket is None:
                bucket = deque()
                self._attempts[key] = bucket
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_attempts:
                retry_after = max(1, int(bucket[0] + self.window_sec - now) + 1)
                return False, retry_after
            bucket.append(now)
            if len(self._attempts) > 2000:
                for stale in [addr for addr, entries in self._attempts.items() if not entries or entries[-1] <= cutoff]:
                    self._attempts.pop(stale, None)
            return True, 0

    def reset(self):
        with self._lock:
            self._attempts.clear()


REGISTER_RATE_LIMITER = RegisterRateLimiter()


# ---------------------------------------------------------------------------
# 이용 토큰 (DB 없는 HMAC-SHA256 서명 토큰)
#   AIN-{YYYYMMDD}-{ID}-{SIG}
#   YYYYMMDD: 만료일(KST 기준 그날 23:59:59까지 유효)
#   ID: 영숫자 6자, SIG: HMAC-SHA256(TOKEN_SECRET, "{YYYYMMDD}:{ID}") 앞 12자리 대문자 hex
# ---------------------------------------------------------------------------

def now_kst():
    return datetime.now(KST)


def today_kst(now=None):
    moment = now or now_kst()
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=KST)
    return moment.astimezone(KST).date()


def format_date_iso(value):
    return value.strftime("%Y-%m-%d")


def token_signature(secret, yyyymmdd, token_id):
    message = ("%s:%s" % (yyyymmdd, token_id)).encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return digest[:TOKEN_SIG_LENGTH].upper()


def generate_token(secret, expiry_date, token_id=None, rand=secrets.choice):
    """expiresAt 날짜(KST 해당일 23:59:59까지)로 서명된 이용 토큰을 만든다."""
    if token_id is None:
        token_id = "".join(rand(TOKEN_ID_ALPHABET) for _ in range(TOKEN_ID_LENGTH))
    yyyymmdd = expiry_date.strftime("%Y%m%d")
    sig = token_signature(secret, yyyymmdd, token_id)
    return "%s-%s-%s-%s" % (TOKEN_PREFIX, yyyymmdd, token_id, sig)


def parse_token(token):
    """토큰 문자열을 (만료일, ID, SIG, 정리된 토큰)으로 푼다. 형식이 틀리면 None."""
    text = str(token or "").strip()
    match = TOKEN_RE.match(text)
    if not match:
        return None
    yyyymmdd, token_id, sig = match.groups()
    try:
        expiry_date = datetime.strptime(yyyymmdd, "%Y%m%d").date()
    except ValueError:
        return None
    return expiry_date, token_id, sig.upper(), text


def is_token_revoked(token, token_id, revoked_entries):
    token_upper = str(token or "").strip().upper()
    id_upper = str(token_id or "").strip().upper()
    for entry in revoked_entries or ():
        value = str(entry or "").strip()
        if not value:
            continue
        if value.upper() == token_upper:
            return True
        if len(value) == TOKEN_ID_LENGTH and value.upper() == id_upper:
            return True
    return False


def token_error_payload(code):
    return {
        "ok": False,
        "valid": False,
        "error": code,
        "message": TOKEN_ERROR_MESSAGES.get(code, code),
    }


def evaluate_token(token, secret=None, revoked=None, now=None):
    """토큰을 검사해 (HTTP 상태, 응답 JSON)을 돌려준다. 200이면 유효하다."""
    secret = get_token_secret() if secret is None else secret
    if not secret:
        # TOKEN_SECRET 미설정: 토큰 검사 비활성화 (기존처럼 동작)
        return 200, {"ok": True, "valid": True, "tokenRequired": False}
    text = str(token or "").strip()
    if not text:
        return 401, token_error_payload("TOKEN_REQUIRED")
    parsed = parse_token(text)
    if parsed is None:
        return 401, token_error_payload("TOKEN_INVALID")
    expiry_date, token_id, sig, clean = parsed
    expected = token_signature(secret, expiry_date.strftime("%Y%m%d"), token_id)
    if not hmac.compare_digest(sig, expected):
        return 401, token_error_payload("TOKEN_INVALID")
    revoked_entries = get_revoked_tokens() if revoked is None else revoked
    if is_token_revoked(clean, token_id, revoked_entries):
        return 403, token_error_payload("TOKEN_REVOKED")
    today = today_kst(now)
    if today > expiry_date:
        return 403, token_error_payload("TOKEN_EXPIRED")
    days_left = (expiry_date - today).days
    return 200, {
        "ok": True,
        "valid": True,
        "expiresAt": format_date_iso(expiry_date),
        "daysLeft": days_left,
    }


def extract_request_token(headers, raw_query):
    """X-App-Token 헤더 → Authorization: Bearer → 쿼리 token 순으로 추출한다."""
    header_token = (headers.get("X-App-Token") or "").strip()
    if header_token:
        return header_token
    authorization = (headers.get("Authorization") or "").strip()
    if authorization:
        pieces = authorization.split(None, 1)
        if len(pieces) == 2 and pieces[0].lower() == "bearer" and pieces[1].strip():
            return pieces[1].strip()
    for name, value in parse_qsl(raw_query or "", keep_blank_values=True):
        if name.lower() == "token" and value.strip():
            return value.strip()
    return ""


# ---------------------------------------------------------------------------
# Supabase REST(PostgREST) 영구 저장 도우미 — 표준 라이브러리 urllib만 사용
#
#  · SUPABASE_URL 과 SUPABASE_SERVICE_ROLE_KEY 가 모두 있을 때만 쓰고, 없으면 기존
#    data/accounts.json · data/inverter_sites.json 파일 저장으로 그대로 동작한다.
#  · 키는 apikey 헤더로 보내고, 예전 service_role JWT(점 2개)일 때만 Authorization: Bearer
#    헤더도 함께 보낸다. 새 sb_secret_... 키는 apikey 헤더만으로 인증된다.
#  · 키·URL 원문은 로그·응답 어디에도 남기지 않는다(오류 로그에서도 가린다).
# ---------------------------------------------------------------------------

class SupabaseError(Exception):
    """Supabase REST 요청 실패(호출부에서 한국어 AccountError 등으로 바꾼다)."""

    def __init__(self, message, status=None, code=None):
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code


def _supabase_log_failure(action, exc):
    safe_log(
        "supabase %s failed: %s" % (action, _error_text(exc)),
        get_supabase_service_key(),
        get_supabase_url(),
        get_token_secret(),
        get_admin_password(),
        get_key(),
        get_kepco_key(),
    )


def _supabase_base_url():
    base = get_supabase_url()
    parsed = urlsplit(base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise SupabaseError("SUPABASE_URL 형식이 올바르지 않습니다.")
    return base


def _supabase_headers(key, extra=None):
    headers = {
        "apikey": key,
        "Accept": "application/json",
    }
    # 예전 service_role JWT(header.payload.signature)는 Authorization 헤더도 필요하다.
    # 새 sb_secret_... 키는 apikey 헤더만으로 인증된다.
    if key.count(".") == 2:
        headers["Authorization"] = "Bearer " + key
    if extra:
        headers.update(extra)
    return headers


def supabase_rest_request(method, table, query=None, body=None, prefer=None, timeout=SUPABASE_TIMEOUT_SEC):
    """PostgREST 요청. 성공하면 (status, parsed_json_or_None), 실패하면 SupabaseError.

    method: GET/POST/PATCH/DELETE, table: 'accounts' | 'inverter_sites'
    query: 이미 인코딩한 필터 문자열(예: 'username=eq.abc&select=*')
    body: JSON 으로 직렬화할 값, prefer: Prefer 헤더(예: 'return=representation')
    """
    if not supabase_configured():
        raise SupabaseError("Supabase 환경변수가 설정되지 않았습니다.")
    key = get_supabase_service_key()
    url = "%s/rest/v1/%s" % (_supabase_base_url(), table)
    if query:
        url += "?" + query
    extra = {"Content-Type": "application/json"}
    if prefer:
        extra["Prefer"] = prefer
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(url, data=data, method=method, headers=_supabase_headers(key, extra))
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = int(getattr(response, "status", None) or getattr(response, "code", 200) or 200)
            raw = response.read(SUPABASE_MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        detail = ""
        try:
            raw_error = exc.read(2048)
            detail = raw_error.decode("utf-8", errors="replace") if raw_error else ""
        except Exception:  # noqa: BLE001
            detail = ""
        pg_code = ""
        if detail:
            try:
                parsed = json.loads(detail)
                if isinstance(parsed, dict):
                    pg_code = str(parsed.get("code") or parsed.get("message") or "")
            except ValueError:
                pg_code = detail[:200]
        raise SupabaseError(
            "HTTP %d%s" % (status, (" (%s)" % pg_code) if pg_code else ""),
            status=status,
            code=pg_code,
        ) from None
    except urllib.error.URLError as exc:
        raise SupabaseError("연결 실패: %s" % _error_text(exc.reason)) from None
    except (socket.timeout, TimeoutError, OSError, ValueError) as exc:
        raise SupabaseError("요청 오류: %s" % _error_text(exc)) from None
    if len(raw) > SUPABASE_MAX_RESPONSE_BYTES:
        raise SupabaseError("응답이 너무 큽니다.")
    if not raw:
        return status, None
    try:
        return status, json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise SupabaseError("응답 JSON 해석 실패: %s" % _error_text(exc)) from None


def _supabase_eq(value):
    """PostgREST 필터 값 인코딩(eq.<value>)."""
    return "eq." + quote(str(value), safe="")


def _account_time_text(value):
    """Supabase timestamptz 문자열을 기존 파일 저장 형식(KST 'YYYY-MM-DD HH:MM:SS')으로 바꾼다."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(KST).strftime("%Y-%m-%d %H:%M:%S")


def _account_iso_text(value):
    """계정 시각 문자열을 Postgres timestamptz에 넣을 ISO 8601(+09:00) 문자열로 바꾼다."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            naive = datetime.strptime(text, fmt)
            return naive.replace(tzinfo=KST).isoformat(timespec="seconds")
        except ValueError:
            continue
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=KST)
    return parsed.isoformat(timespec="seconds")


def _account_from_row(row):
    """Postgres accounts 행(snake_case) → 기존 Python 계정 dict(camelCase)."""
    if not isinstance(row, dict):
        return None
    return {
        "username": normalize_account_username(row.get("username")),
        "displayName": str(row.get("display_name") or ""),
        "passwordHash": str(row.get("password_hash") or ""),
        "active": bool(row.get("active", True)),
        "token": row.get("token") or None,
        "email": row.get("email") or None,
        "phone": row.get("phone") or None,
        "agreedTermsAt": _account_time_text(row.get("agreed_terms_at")),
        "trialUsed": bool(row.get("trial_used", False)),
        "createdAt": _account_time_text(row.get("created_at")),
        "updatedAt": _account_time_text(row.get("updated_at")),
        "lastLoginAt": _account_time_text(row.get("last_login_at")),
    }


_ACCOUNT_CHANGE_COLUMNS = {
    "passwordHash": "password_hash",
    "displayName": "display_name",
    "active": "active",
    "token": "token",
    "email": "email",
    "phone": "phone",
    "agreedTermsAt": "agreed_terms_at",
    "trialUsed": "trial_used",
    "lastLoginAt": "last_login_at",
    "updatedAt": "updated_at",
}


def _account_row_from_changes(changes):
    row = {}
    for field, value in changes.items():
        column = _ACCOUNT_CHANGE_COLUMNS.get(field)
        if not column:
            continue
        if column in ("agreed_terms_at", "last_login_at", "updated_at"):
            row[column] = _account_iso_text(value)
        elif column == "token":
            row[column] = value or None
        else:
            row[column] = value
    return row


def _account_insert_row(account):
    return {
        "username": normalize_account_username(account.get("username")),
        "display_name": str(account.get("displayName") or ""),
        "password_hash": str(account.get("passwordHash") or ""),
        "active": bool(account.get("active", True)),
        "token": account.get("token") or None,
        "email": account.get("email") or None,
        "phone": account.get("phone") or None,
        "agreed_terms_at": _account_iso_text(account.get("agreedTermsAt")),
        "trial_used": bool(account.get("trialUsed", False)),
        "created_at": _account_iso_text(account.get("createdAt")),
        "updated_at": _account_iso_text(account.get("updatedAt")),
        "last_login_at": _account_iso_text(account.get("lastLoginAt")),
    }


def _supabase_account_get(username):
    query = "username=%s&select=*&limit=1" % _supabase_eq(username)
    _status, data = supabase_rest_request("GET", "accounts", query=query)
    if isinstance(data, list) and data:
        return _account_from_row(data[0])
    return None


def _supabase_account_find_by_email(email):
    query = "email=%s&select=username&limit=1" % _supabase_eq(email)
    _status, data = supabase_rest_request("GET", "accounts", query=query)
    return bool(isinstance(data, list) and data)


def _supabase_accounts_all():
    query = "select=*&order=created_at.asc,username.asc"
    _status, data = supabase_rest_request("GET", "accounts", query=query)
    if not isinstance(data, list):
        return []
    return [item for item in (_account_from_row(row) for row in data) if item]


def _supabase_account_insert(account):
    row = _account_insert_row(account)
    _status, data = supabase_rest_request(
        "POST", "accounts", body=row, prefer="return=representation"
    )
    if isinstance(data, list) and data:
        saved = _account_from_row(data[0])
        if saved:
            return saved
    return dict(account)


def _supabase_account_update(username, changes):
    row = _account_row_from_changes(changes)
    query = "username=%s" % _supabase_eq(username)
    _status, data = supabase_rest_request(
        "PATCH", "accounts", query=query, body=row, prefer="return=representation"
    )
    if isinstance(data, list) and data:
        return _account_from_row(data[0])
    return None


def _supabase_account_delete(username):
    query = "username=%s" % _supabase_eq(username)
    supabase_rest_request("DELETE", "accounts", query=query)


# ---------------------------------------------------------------------------
# 시공사 계정 (2단계) — Supabase(accounts) 또는 data/accounts.json + 서명 세션 토큰 acct_<b64>.<sig>
#
#  · 계정 로그인 성공 시 TOKEN_SECRET 으로 서명한 세션 토큰(기본 30일)을 발급한다.
#  · 일반 이용 토큰 자리에 acct_ 세션 토큰이 오면 계정 서명·만료·활성 여부를 확인한 뒤
#    계정에 연결된 이용 토큰(token)의 유효(서명·만료·미폐기) 여부까지 확인한다.
#  · /api/auth/me, /api/auth/redeem-token 은 세션만 유효하면 연결 토큰이 없거나
#    만료됐어도 사용할 수 있다(새 토큰 충전 경로).
# ---------------------------------------------------------------------------

def account_error_payload(code):
    return {
        "ok": False,
        "error": code,
        "message": ACCOUNT_ERROR_MESSAGES.get(code, code),
    }


class AccountError(Exception):
    """시공사 계정 API에서 클라이언트에 돌려 줄 오류."""

    def __init__(self, code, message, status=400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def normalize_account_username(value):
    return str(value or "").strip().lower()


def is_valid_account_username(username):
    return bool(ACCOUNT_USERNAME_RE.match(str(username or "")))


def hash_account_password(password, salt=None, iterations=None):
    """표준 라이브러리 pbkdf2_hmac('sha256') + 랜덤 salt. 결과: pbkdf2_sha256$<iter>$<salt hex>$<hash hex>"""
    rounds = ACCOUNT_PBKDF2_ITERATIONS if iterations is None else int(iterations)
    raw_salt = secrets.token_bytes(ACCOUNT_PASSWORD_SALT_BYTES) if salt is None else bytes(salt)
    digest = hashlib.pbkdf2_hmac("sha256", str(password or "").encode("utf-8"), raw_salt, rounds)
    return "%s$%d$%s$%s" % (ACCOUNT_PASSWORD_HASH_PREFIX, rounds, raw_salt.hex(), digest.hex())


def verify_account_password(password, stored):
    text = str(stored or "")
    parts = text.split("$")
    if len(parts) != 4 or parts[0] != ACCOUNT_PASSWORD_HASH_PREFIX:
        return False
    try:
        rounds = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected = bytes.fromhex(parts[3])
    except ValueError:
        return False
    if rounds < 1 or rounds > 10000000 or not expected:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", str(password or "").encode("utf-8"), salt, rounds)
    return hmac.compare_digest(digest, expected)


def get_accounts_file():
    return os.path.join(get_inverter_data_dir(), "accounts.json")


_ACCOUNTS_LOCK = threading.Lock()


def _accounts_store_load():
    try:
        with open(get_accounts_file(), "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {"version": 1, "accounts": {}}
    if not isinstance(data, dict) or not isinstance(data.get("accounts"), dict):
        return {"version": 1, "accounts": {}}
    return data


def _accounts_store_save(store):
    directory = get_inverter_data_dir()
    os.makedirs(directory, exist_ok=True)
    path = get_accounts_file()
    tmp = path + ".tmp.%d.%d" % (os.getpid(), threading.get_ident())
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(store, handle, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def _account_insert_record(account):
    """계정 레코드를 저장소(Supabase 또는 파일)에 추가한다. 같은 아이디·이메일이 있으면 409."""
    username = normalize_account_username(account.get("username"))
    email = normalize_account_username(account.get("email")) if account.get("email") else None
    if supabase_configured():
        try:
            with _ACCOUNTS_LOCK:
                if _supabase_account_get(username) is not None:
                    raise AccountError("ACCOUNT_EXISTS", "이미 등록된 아이디입니다.", 409)
                if email and _supabase_account_find_by_email(email):
                    raise AccountError("EMAIL_EXISTS", ACCOUNT_ERROR_MESSAGES["EMAIL_EXISTS"], 409)
                return _supabase_account_insert(account)
        except SupabaseError as exc:
            _supabase_log_failure("accounts.insert", exc)
            if exc.status == 409:
                if "email" in (exc.code or "").lower():
                    raise AccountError("EMAIL_EXISTS", ACCOUNT_ERROR_MESSAGES["EMAIL_EXISTS"], 409) from None
                raise AccountError("ACCOUNT_EXISTS", "이미 등록된 아이디입니다.", 409) from None
            raise AccountError("STORAGE_ERROR", ACCOUNT_ERROR_MESSAGES["STORAGE_ERROR"], 503) from None
    with _ACCOUNTS_LOCK:
        store = _accounts_store_load()
        accounts = store.setdefault("accounts", {})
        if username in accounts:
            raise AccountError("ACCOUNT_EXISTS", "이미 등록된 아이디입니다.", 409)
        if email:
            for other in accounts.values():
                if isinstance(other, dict) and normalize_account_username(other.get("email")) == email:
                    raise AccountError("EMAIL_EXISTS", ACCOUNT_ERROR_MESSAGES["EMAIL_EXISTS"], 409)
        accounts[username] = account
        store["version"] = 1
        store["updatedAt"] = account.get("updatedAt")
        _accounts_store_save(store)
    return dict(account)


def get_account(username):
    """계정 레코드 사본. 없으면 None."""
    key = normalize_account_username(username)
    if not key:
        return None
    if supabase_configured():
        try:
            return _supabase_account_get(key)
        except SupabaseError as exc:
            _supabase_log_failure("accounts.get", exc)
            raise AccountError("STORAGE_ERROR", ACCOUNT_ERROR_MESSAGES["STORAGE_ERROR"], 503) from None
    with _ACCOUNTS_LOCK:
        store = _accounts_store_load()
        account = store.get("accounts", {}).get(key)
    return dict(account) if isinstance(account, dict) else None


def _account_now_text(now=None):
    return _as_kst(now).strftime("%Y-%m-%d %H:%M:%S")


def account_token_state(account, secret=None, revoked=None, now=None):
    """계정에 연결된 이용 토큰 상태를 {tokenStatus, tokenId, expiresAt, daysLeft, label} 로 돌려준다."""
    raw = str((account or {}).get("token") or "").strip()
    if not raw:
        return {
            "tokenStatus": "missing",
            "tokenId": None,
            "expiresAt": None,
            "daysLeft": None,
            "label": ACCOUNT_TOKEN_STATUS_LABELS["missing"],
        }
    parsed = parse_token(raw)
    token_id = parsed[1] if parsed else None
    expires_iso = format_date_iso(parsed[0]) if parsed else None
    days_left = (parsed[0] - today_kst(now)).days if parsed else None
    status, payload = evaluate_token(raw, secret=secret, revoked=revoked, now=now)
    if status == 200:
        if payload.get("expiresAt"):
            expires_iso = str(payload.get("expiresAt"))
        if payload.get("daysLeft") is not None:
            days_left = payload.get("daysLeft")
        state = "valid"
    elif payload.get("error") == "TOKEN_EXPIRED":
        state = "expired"
    else:
        state = "invalid"
    return {
        "tokenStatus": state,
        "tokenId": token_id,
        "expiresAt": expires_iso,
        "daysLeft": days_left,
        "label": ACCOUNT_TOKEN_STATUS_LABELS[state],
    }


def account_public_info(account, secret=None, revoked=None, now=None):
    """비밀번호 해시·토큰 원문을 뺀 공개 계정 정보(로그인·/api/auth/me·관리자 목록 공용)."""
    account = account or {}
    info = {
        "username": normalize_account_username(account.get("username")),
        "displayName": str(account.get("displayName") or ""),
        "active": bool(account.get("active", True)),
        "email": account.get("email") or None,
        "phone": account.get("phone") or None,
        "trialUsed": bool(account.get("trialUsed", False)),
        # 자체 회원가입한 계정(약관 동의 시각이 있음) — 관리자 화면에서 '토큰 대기' 표시에 쓴다.
        "selfRegistered": bool(account.get("agreedTermsAt")),
        "createdAt": account.get("createdAt"),
        "updatedAt": account.get("updatedAt"),
        "lastLoginAt": account.get("lastLoginAt"),
    }
    if account.get("agreedTermsAt"):
        info["agreedTermsAt"] = account.get("agreedTermsAt")
    info.update(account_token_state(account, secret=secret, revoked=revoked, now=now))
    return info


def _account_b64encode(raw_bytes):
    return base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")


def _account_b64decode(text):
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + padding).encode("ascii"))


def account_session_signature(secret, payload_b64):
    message = (ACCOUNT_SESSION_PREFIX + payload_b64).encode("ascii")
    return hmac.new(str(secret).encode("utf-8"), message, hashlib.sha256).hexdigest()[:ACCOUNT_SESSION_SIG_LENGTH].upper()


def is_account_session_token(token):
    return str(token or "").strip().startswith(ACCOUNT_SESSION_PREFIX)


def issue_account_session(username, secret, days=ACCOUNT_SESSION_DAYS, now=None):
    """acct_<b64payload>.<sig> 세션 토큰과 만료 시각 문자열을 돌려준다."""
    moment = _as_kst(now)
    expires_moment = moment + timedelta(days=int(days))
    payload = {
        "sub": normalize_account_username(username),
        "iat": int(moment.timestamp()),
        "exp": int(expires_moment.timestamp()),
    }
    payload_b64 = _account_b64encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = account_session_signature(secret, payload_b64)
    token = "%s%s.%s" % (ACCOUNT_SESSION_PREFIX, payload_b64, sig)
    return token, expires_moment.strftime("%Y-%m-%d %H:%M:%S")


def parse_account_session(token, secret, now=None):
    """(payload, error_code). 서명·만료가 맞으면 error_code None."""
    text = str(token or "").strip()
    if not text.startswith(ACCOUNT_SESSION_PREFIX):
        return None, "ACCOUNT_SESSION_INVALID"
    body_part = text[len(ACCOUNT_SESSION_PREFIX):]
    if "." not in body_part:
        return None, "ACCOUNT_SESSION_INVALID"
    payload_b64, sig = body_part.rsplit(".", 1)
    if not payload_b64 or len(sig) != ACCOUNT_SESSION_SIG_LENGTH:
        return None, "ACCOUNT_SESSION_INVALID"
    expected = account_session_signature(secret, payload_b64)
    if not hmac.compare_digest(sig.upper(), expected):
        return None, "ACCOUNT_SESSION_INVALID"
    try:
        payload = json.loads(_account_b64decode(payload_b64).decode("utf-8"))
    except (ValueError, TypeError, UnicodeError):
        return None, "ACCOUNT_SESSION_INVALID"
    if not isinstance(payload, dict) or not isinstance(payload.get("sub"), str):
        return None, "ACCOUNT_SESSION_INVALID"
    exp = payload.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        return None, "ACCOUNT_SESSION_INVALID"
    if _as_kst(now).timestamp() >= float(exp):
        return None, "ACCOUNT_SESSION_EXPIRED"
    return payload, None


def verify_account_session(token, secret=None, now=None):
    """계정 세션만 확인한다(연결 토큰은 보지 않는다). (status, payload_or_info, account)"""
    secret = get_token_secret() if secret is None else secret
    if not secret:
        return 503, {
            "ok": False,
            "error": "TOKEN_SECRET_MISSING",
            "message": "TOKEN_SECRET 환경변수가 설정되지 않았습니다.",
        }, None
    payload, error_code = parse_account_session(token, secret, now=now)
    if error_code:
        return 401, account_error_payload(error_code), None
    username = normalize_account_username(payload.get("sub"))
    account = None
    if is_valid_account_username(username):
        try:
            account = get_account(username)
        except AccountError as exc:
            return exc.status, {"ok": False, "error": exc.code, "message": exc.message}, None
    if account is None:
        return 401, account_error_payload("ACCOUNT_SESSION_INVALID"), None
    if not bool(account.get("active", True)):
        return 403, account_error_payload("ACCOUNT_INACTIVE"), account
    info = account_public_info(account, secret=secret, now=now)
    info["ok"] = True
    info["sessionExpiresAt"] = datetime.fromtimestamp(float(payload["exp"]), KST).strftime("%Y-%m-%d %H:%M:%S")
    return 200, info, account


def authorize_usage_token(token, secret=None, revoked=None, now=None):
    """보호된 API용 인증: 일반 이용 토큰은 기존 그대로, acct_ 세션은 계정+연결 토큰까지 확인.

    반환값 (status, payload, ctx). status 200 이면 통과이고 ctx 에 account/tokenId/expiresAt 가 있다.
    """
    secret = get_token_secret() if secret is None else secret
    if not secret:
        return 200, None, {"mode": "open", "account": "", "tokenId": "", "expiresAt": "", "usageToken": ""}
    text = str(token or "").strip()
    if is_account_session_token(text):
        status, payload, account = verify_account_session(text, secret=secret, now=now)
        account_name = normalize_account_username((account or {}).get("username"))
        if not account_name and isinstance(payload, dict):
            account_name = normalize_account_username(payload.get("username"))
        ctx = {
            "mode": "account",
            "account": account_name if is_valid_account_username(account_name) else "",
            "tokenId": "",
            "expiresAt": "",
            "usageToken": "",
        }
        if status != 200:
            return status, payload, ctx
        linked = str((account or {}).get("token") or "").strip()
        parsed = parse_token(linked) if linked else None
        if parsed is not None:
            ctx["tokenId"] = parsed[1]
            ctx["expiresAt"] = format_date_iso(parsed[0])
            ctx["usageToken"] = parsed[3]
        token_status, token_payload = evaluate_token(linked, secret=secret, revoked=revoked, now=now)
        if token_status != 200:
            err = token_payload.get("error", "")
            if err == "TOKEN_REQUIRED":
                code = "ACCOUNT_TOKEN_REQUIRED"
            elif err == "TOKEN_EXPIRED":
                code = "ACCOUNT_TOKEN_EXPIRED"
            else:
                code = "ACCOUNT_TOKEN_INVALID"
            return 403, account_error_payload(code), ctx
        ctx["tokenValid"] = True
        return 200, None, ctx
    status, payload = evaluate_token(text, secret=secret, revoked=revoked, now=now)
    if status != 200:
        return status, payload, None
    token_id, expires_iso = inspect_token_for_stats(text, secret=secret)
    return 200, payload, {
        "mode": "token",
        "account": "",
        "tokenId": token_id,
        "expiresAt": expires_iso,
        "usageToken": text,
    }


def account_login(username, password, secret):
    """아이디·비밀번호 검증 → 세션 토큰 발급. 실패 시 AccountError."""
    key = normalize_account_username(username)
    account = get_account(key) if is_valid_account_username(key) else None
    if account is None:
        # 없는 아이디도 비슷한 시간이 걸리도록 더미 해시를 계산한다.
        hash_account_password(str(password or ""))
        raise AccountError("ACCOUNT_INVALID_CREDENTIALS", ACCOUNT_ERROR_MESSAGES["ACCOUNT_INVALID_CREDENTIALS"], 401)
    if not verify_account_password(str(password or ""), account.get("passwordHash")):
        raise AccountError("ACCOUNT_INVALID_CREDENTIALS", ACCOUNT_ERROR_MESSAGES["ACCOUNT_INVALID_CREDENTIALS"], 401)
    if not bool(account.get("active", True)):
        raise AccountError("ACCOUNT_INACTIVE", ACCOUNT_ERROR_MESSAGES["ACCOUNT_INACTIVE"], 403)
    now_text = _account_now_text()
    if supabase_configured():
        try:
            with _ACCOUNTS_LOCK:
                updated = _supabase_account_update(key, {"lastLoginAt": now_text})
        except SupabaseError as exc:
            # 마지막 로그인 시각 기록 실패로 로그인 자체를 막지는 않는다.
            _supabase_log_failure("accounts.login_update", exc)
            updated = None
        if isinstance(updated, dict):
            account = updated
        else:
            account = dict(account, lastLoginAt=now_text)
    else:
        with _ACCOUNTS_LOCK:
            store = _accounts_store_load()
            stored = store.get("accounts", {}).get(key)
            if not isinstance(stored, dict):
                raise AccountError("ACCOUNT_INVALID_CREDENTIALS", ACCOUNT_ERROR_MESSAGES["ACCOUNT_INVALID_CREDENTIALS"], 401)
            stored["lastLoginAt"] = now_text
            _accounts_store_save(store)
            account = dict(stored)
    session_token, session_expires = issue_account_session(key, secret)
    info = account_public_info(account, secret=secret)
    info["ok"] = True
    info["sessionToken"] = session_token
    info["sessionExpiresAt"] = session_expires
    return info


def _clean_account_token_for_store(raw_token):
    """관리자가 연결하는 이용 토큰을 검증해 정리된 토큰 문자열을 돌려준다. 유효하지 않으면 AccountError."""
    text = str(raw_token or "").strip()
    parsed = parse_token(text)
    if parsed is None:
        raise AccountError("INVALID_TOKEN", "이용 토큰 형식이 올바르지 않습니다. (예: AIN-20270119-A1B2C3-9F8E7D6C5B4A)", 400)
    status, payload = evaluate_token(text)
    if status != 200:
        raise AccountError("INVALID_TOKEN", payload.get("message") or "유효하지 않은 이용 토큰입니다.", 400)
    return parsed[3]


def _account_parse_bool(value):
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on", "y", "활성"):
        return True
    if text in ("0", "false", "no", "off", "n", "비활성"):
        return False
    raise AccountError("INVALID_REQUEST", "active 값은 true 또는 false 여야 합니다.", 400)


def _clean_account_password(password):
    text = str(password or "")
    if len(text) < ACCOUNT_MIN_PASSWORD_LENGTH or len(text) > ACCOUNT_MAX_PASSWORD_LENGTH:
        raise AccountError(
            "INVALID_PASSWORD",
            "비밀번호는 %d자 이상 %d자 이하여야 합니다." % (ACCOUNT_MIN_PASSWORD_LENGTH, ACCOUNT_MAX_PASSWORD_LENGTH),
            400,
        )
    return text


def _account_password_value(data):
    """계정 비밀번호 입력값. password 를 우선으로 하고 호환 키도 받는다."""
    if not isinstance(data, dict):
        return None
    for key in ("password", "accountPassword", "account_password", "newPassword", "new_password"):
        value = data.get(key)
        if value not in (None, ""):
            return str(value)
    return None


def _clean_account_email(raw_email):
    email = normalize_account_username(raw_email)
    if not email:
        raise AccountError("INVALID_EMAIL", "이메일을 입력해주세요.", 400)
    if len(email) > ACCOUNT_MAX_EMAIL_LENGTH or not ACCOUNT_EMAIL_RE.match(email):
        raise AccountError("INVALID_EMAIL", ACCOUNT_ERROR_MESSAGES["INVALID_EMAIL"], 400)
    return email


def _clean_account_phone(raw_phone):
    text = str(raw_phone or "").strip()
    if not text:
        return None
    if len(text) > ACCOUNT_MAX_PHONE_LENGTH:
        raise AccountError("INVALID_PHONE", ACCOUNT_ERROR_MESSAGES["INVALID_PHONE"], 400)
    return text


def _account_parse_terms_agreed(value):
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on", "y", "동의")


def account_create(data):
    """관리자 계정 생성(기존 동작 유지 · 이메일·연락처는 선택)."""
    data = data if isinstance(data, dict) else {}
    username = normalize_account_username(data.get("username"))
    if not is_valid_account_username(username):
        raise AccountError(
            "INVALID_USERNAME",
            "아이디는 영문 소문자·숫자·_·-·. 로 된 3~32자여야 합니다.",
            400,
        )
    password = _clean_account_password(_account_password_value(data))
    display_name = str(data.get("displayName") or "").strip()[:ACCOUNT_MAX_DISPLAY_NAME_LENGTH] or username
    token_value = data.get("token")
    token_text = None
    if token_value is not None and str(token_value).strip():
        token_text = _clean_account_token_for_store(token_value)
    email = _clean_account_email(data.get("email")) if str(data.get("email") or "").strip() else None
    phone = _clean_account_phone(data.get("phone"))
    now_text = _account_now_text()
    account = {
        "username": username,
        "displayName": display_name,
        "passwordHash": hash_account_password(password),
        "active": True,
        "token": token_text,
        "email": email,
        "phone": phone,
        "agreedTermsAt": None,
        "trialUsed": False,
        "createdAt": now_text,
        "updatedAt": now_text,
        "lastLoginAt": None,
    }
    return _account_insert_record(account)


def account_register(data, now=None):
    """자체 회원가입 — active=true, token=null, trialUsed=false (관리자 토큰 발급 대기).

    자동 체험 토큰은 절대 발급하지 않는다. 관리자가 /admin 에서 이용 토큰을 연결해야
    보호된 API(/req, /ned, /kepco, /api/inverter/*)를 쓸 수 있다.
    """
    data = data if isinstance(data, dict) else {}
    username = normalize_account_username(data.get("username"))
    if not is_valid_account_username(username):
        raise AccountError(
            "INVALID_USERNAME",
            "아이디는 영문 소문자·숫자·_·-·. 로 된 3~32자여야 합니다.",
            400,
        )
    password = str(_account_password_value(data) or "")
    if len(password) < ACCOUNT_SIGNUP_MIN_PASSWORD_LENGTH or len(password) > ACCOUNT_MAX_PASSWORD_LENGTH:
        raise AccountError(
            "INVALID_PASSWORD",
            "비밀번호는 %d자 이상 %d자 이하여야 합니다." % (ACCOUNT_SIGNUP_MIN_PASSWORD_LENGTH, ACCOUNT_MAX_PASSWORD_LENGTH),
            400,
        )
    display_name = str(data.get("displayName") or "").strip()
    if not display_name:
        raise AccountError("INVALID_DISPLAY_NAME", ACCOUNT_ERROR_MESSAGES["INVALID_DISPLAY_NAME"], 400)
    display_name = display_name[:ACCOUNT_MAX_DISPLAY_NAME_LENGTH]
    email = _clean_account_email(data.get("email"))
    phone = _clean_account_phone(data.get("phone"))
    if not _account_parse_terms_agreed(data.get("agreedTerms")):
        raise AccountError("TERMS_NOT_AGREED", ACCOUNT_ERROR_MESSAGES["TERMS_NOT_AGREED"], 400)
    now_text = _account_now_text(now)
    account = {
        "username": username,
        "displayName": display_name,
        "passwordHash": hash_account_password(password),
        "active": True,
        "token": None,
        "email": email,
        "phone": phone,
        "agreedTermsAt": _as_kst(now).isoformat(timespec="seconds"),
        "trialUsed": False,
        "createdAt": now_text,
        "updatedAt": now_text,
        "lastLoginAt": None,
    }
    return _account_insert_record(account)


def account_update(data):
    data = data if isinstance(data, dict) else {}
    username = normalize_account_username(data.get("username"))
    if not username:
        raise AccountError("INVALID_REQUEST", "아이디(username)를 입력해주세요.", 400)
    changes = {}
    new_password = _account_password_value(data)
    if new_password is not None:
        changes["passwordHash"] = hash_account_password(_clean_account_password(new_password))
    if "displayName" in data and data.get("displayName") is not None:
        display_name = str(data.get("displayName")).strip()[:ACCOUNT_MAX_DISPLAY_NAME_LENGTH]
        if not display_name:
            raise AccountError("INVALID_REQUEST", "업체명(displayName)은 비울 수 없습니다.", 400)
        changes["displayName"] = display_name
    if "active" in data and data.get("active") is not None:
        changes["active"] = _account_parse_bool(data.get("active"))
    if "token" in data:
        token_value = data.get("token")
        token_text = "" if token_value is None else str(token_value).strip()
        changes["token"] = _clean_account_token_for_store(token_text) if token_text else None
    if "email" in data and data.get("email") is not None:
        email_text = str(data.get("email")).strip()
        changes["email"] = _clean_account_email(email_text) if email_text else None
    if "phone" in data:
        changes["phone"] = _clean_account_phone(data.get("phone"))
    now_text = _account_now_text()
    changes["updatedAt"] = now_text
    if supabase_configured():
        try:
            with _ACCOUNTS_LOCK:
                current = _supabase_account_get(username)
                if not isinstance(current, dict):
                    raise AccountError("ACCOUNT_NOT_FOUND", "계정을 찾을 수 없습니다: %s" % username, 404)
                new_email = changes.get("email")
                if new_email and normalize_account_username(new_email) != normalize_account_username(current.get("email")):
                    if _supabase_account_find_by_email(normalize_account_username(new_email)):
                        raise AccountError("EMAIL_EXISTS", ACCOUNT_ERROR_MESSAGES["EMAIL_EXISTS"], 409)
                saved = _supabase_account_update(username, changes)
        except SupabaseError as exc:
            _supabase_log_failure("accounts.update", exc)
            if exc.status == 409:
                raise AccountError("EMAIL_EXISTS", ACCOUNT_ERROR_MESSAGES["EMAIL_EXISTS"], 409) from None
            raise AccountError("STORAGE_ERROR", ACCOUNT_ERROR_MESSAGES["STORAGE_ERROR"], 503) from None
        merged = dict(current)
        merged.update(changes)
        return saved if isinstance(saved, dict) else merged
    with _ACCOUNTS_LOCK:
        store = _accounts_store_load()
        accounts = store.setdefault("accounts", {})
        account = accounts.get(username)
        if not isinstance(account, dict):
            raise AccountError("ACCOUNT_NOT_FOUND", "계정을 찾을 수 없습니다: %s" % username, 404)
        new_email = changes.get("email")
        if new_email:
            for other_name, other in accounts.items():
                if other_name != username and isinstance(other, dict) and normalize_account_username(other.get("email")) == normalize_account_username(new_email):
                    raise AccountError("EMAIL_EXISTS", ACCOUNT_ERROR_MESSAGES["EMAIL_EXISTS"], 409)
        account.update(changes)
        store["version"] = 1
        store["updatedAt"] = now_text
        _accounts_store_save(store)
        return dict(account)


def account_delete(username):
    key = normalize_account_username(username)
    if not key:
        raise AccountError("INVALID_REQUEST", "아이디(username)를 입력해주세요.", 400)
    if supabase_configured():
        try:
            with _ACCOUNTS_LOCK:
                current = _supabase_account_get(key)
                if not isinstance(current, dict):
                    raise AccountError("ACCOUNT_NOT_FOUND", "계정을 찾을 수 없습니다: %s" % key, 404)
                _supabase_account_delete(key)
        except SupabaseError as exc:
            _supabase_log_failure("accounts.delete", exc)
            raise AccountError("STORAGE_ERROR", ACCOUNT_ERROR_MESSAGES["STORAGE_ERROR"], 503) from None
        return key
    with _ACCOUNTS_LOCK:
        store = _accounts_store_load()
        accounts = store.setdefault("accounts", {})
        if key not in accounts:
            raise AccountError("ACCOUNT_NOT_FOUND", "계정을 찾을 수 없습니다: %s" % key, 404)
        del accounts[key]
        store["version"] = 1
        store["updatedAt"] = _account_now_text()
        _accounts_store_save(store)
    return key


def list_accounts_info(secret=None):
    if supabase_configured():
        try:
            records = _supabase_accounts_all()
        except SupabaseError as exc:
            _supabase_log_failure("accounts.list", exc)
            raise AccountError("STORAGE_ERROR", ACCOUNT_ERROR_MESSAGES["STORAGE_ERROR"], 503) from None
    else:
        with _ACCOUNTS_LOCK:
            store = _accounts_store_load()
            records = [dict(item) for item in store.get("accounts", {}).values() if isinstance(item, dict)]
    records.sort(key=lambda item: (str(item.get("createdAt") or ""), str(item.get("username") or "")))
    return [account_public_info(item, secret=secret) for item in records]


def account_set_token(username, token):
    """계정에 이용 토큰을 저장·연결한다. 갱신된 공개 정보를 돌려준다."""
    key = normalize_account_username(username)
    now_text = _account_now_text()
    if supabase_configured():
        try:
            with _ACCOUNTS_LOCK:
                current = _supabase_account_get(key)
                if not isinstance(current, dict):
                    raise AccountError("ACCOUNT_NOT_FOUND", "계정을 찾을 수 없습니다: %s" % key, 404)
                changes = {"token": token, "updatedAt": now_text}
                saved = _supabase_account_update(key, changes)
        except SupabaseError as exc:
            _supabase_log_failure("accounts.set_token", exc)
            raise AccountError("STORAGE_ERROR", ACCOUNT_ERROR_MESSAGES["STORAGE_ERROR"], 503) from None
        merged = dict(current)
        merged.update(changes)
        saved_account = saved if isinstance(saved, dict) else merged
    else:
        with _ACCOUNTS_LOCK:
            store = _accounts_store_load()
            account = store.get("accounts", {}).get(key)
            if not isinstance(account, dict):
                raise AccountError("ACCOUNT_NOT_FOUND", "계정을 찾을 수 없습니다: %s" % key, 404)
            account["token"] = token
            account["updatedAt"] = now_text
            store["version"] = 1
            store["updatedAt"] = now_text
            _accounts_store_save(store)
            saved_account = dict(account)
    info = account_public_info(saved_account)
    info["ok"] = True
    return info


# ---------------------------------------------------------------------------
# 접속 현황 통계 (메모리 전용 — 서버가 재시작되면 초기화)
#
#   /admin 페이지의 [접속 현황] 이 POST /admin/stats 로 조회한다(관리자 비밀번호 인증 후).
#   토큰 ID·만료일·IP 이외의 토큰 원문·인증키·비밀번호는 저장하지 않는다.
# ---------------------------------------------------------------------------

# 경로 분류: 웹 앱 메인(/)과 앱이 쓰는 API 경로만 집계한다.
# REQUEST_KIND_LABELS 는 화면 라벨, RECENT_LOG_EXCLUDED_KINDS 는 최근 활동 로그에서 빼는 종류다.
REQUEST_KIND_LABELS = {
    "web": "웹 접속",
    "address": "주소 검색",
    "data": "지적·용도 조회",
    "land": "토지대장",
    "kepco": "한전 선로용량",
    "tile": "지도 타일",
    "token_check": "토큰 확인",
    "inverter": "인버터 조회",
}
API_REQUEST_KINDS = ("address", "data", "land", "kepco", "tile", "token_check", "inverter")
RECENT_LOG_EXCLUDED_KINDS = frozenset({"tile"})
STATS_MEMORY_NOTE = (
    "기록은 서버 메모리에만 보관되므로 서버가 재시작되면(무료 플랜은 하루 1회 자동 정지 후 재시작 포함) "
    "모두 초기화됩니다. 지도 타일 요청은 최근 활동에는 남기지 않고 횟수만 집계합니다."
)


def classify_request_path(pathname):
    """요청 경로를 접속 현황 종류 키로 바꾼다. 집계 대상이 아니면 빈 문자열."""
    path = str(pathname or "")
    if path == "/":
        return "web"
    if path == "/req/address":
        return "address"
    if path == "/req/data":
        return "data"
    if path == "/ned/data/ladfrlList":
        return "land"
    if path == KEPCO_PROXY_PATH:
        return "kepco"
    if WMTS_PATH_RE.match(path):
        return "tile"
    if path == TOKEN_CHECK_PATH:
        return "token_check"
    if path in (INVERTER_SITES_PATH, INVERTER_QUERY_PATH):
        return "inverter"
    return ""


def inspect_token_for_stats(token, secret=None):
    """통계용으로 토큰에서 (토큰 ID, 만료일 YYYY-MM-DD)를 뽑는다.

    형식이 맞고(TOKEN_SECRET 이 설정된 경우 서명도 유효한) 토큰만 값을 돌려준다.
    위조·깨진 토큰이 진짜 토큰의 사용 현황에 섞이지 않도록, 아니면 ("", "")를 돌려준다.
    토큰 원문은 저장하지 않는다.
    """
    secret = get_token_secret() if secret is None else secret
    text = str(token or "").strip()
    if not text:
        return "", ""
    parsed = parse_token(text)
    if parsed is None:
        return "", ""
    expiry_date, token_id, sig, _clean = parsed
    if secret:
        expected = token_signature(secret, expiry_date.strftime("%Y%m%d"), token_id)
        if not hmac.compare_digest(sig, expected):
            return "", ""
    return token_id, format_date_iso(expiry_date)


def _as_kst(moment):
    if moment is None:
        return now_kst()
    if moment.tzinfo is None:
        return moment.replace(tzinfo=KST)
    return moment.astimezone(KST)


class AccessStats:
    """스레드 안전한 인메모리 접속 현황.

    - 웹 앱 메인(/) 접속 수: 오늘(KST) / 가동 누적
    - API 요청 수와 종류별 횟수(주소 검색·지적·용도·토지대장·한전·지도 타일·토큰 확인)
    - 고유 접속 IP 수: 오늘 / 누적(누적은 최대 MAX_TRACKED_IPS 개, 넘치면 오래된 IP부터 삭제)
    - 토큰 ID별 사용 현황(첫·마지막 접속 시각, 요청 수, 주소 검색 횟수, 마지막 IP, 만료일)
    - 최근 활동 로그(deque maxlen=RECENT_ACTIVITY_MAX, 지도 타일 제외)
    """

    def __init__(self, clock=None):
        self._lock = threading.Lock()
        self._clock = clock or now_kst
        started = _as_kst(self._clock())
        self._started_at = started
        self._day = started.date()
        self._web_today = 0
        self._web_total = 0
        self._api_today = 0
        self._api_total = 0
        self._kind_today = {}
        self._kind_total = {}
        self._ips_today = set()
        self._ips_total = OrderedDict()  # ip -> True (오래된 순, 상한 초과 시 오래된 것부터 삭제)
        self._tokens = OrderedDict()     # token_id -> 사용 현황 (오래된 순, 상한 초과 시 삭제)
        self._recent = deque(maxlen=RECENT_ACTIVITY_MAX)

    def _roll_day_locked(self, day):
        """KST 날짜가 바뀌면 '오늘' 기준 값을 0으로 되돌린다(누적 값은 유지)."""
        if day != self._day:
            self._day = day
            self._web_today = 0
            self._api_today = 0
            self._kind_today = {}
            self._ips_today = set()

    def record(self, pathname, status, ip="", token_id="", expires_at="", now=None, account=""):
        """요청 1건을 기록한다. pathname 은 쿼리 없는 경로만(주소·토큰 원문을 남기지 않는다).

        account 는 acct_ 계정 세션으로 들어온 요청의 시공사 아이디다(일반 토큰 요청은 빈 문자열).
        """
        kind = classify_request_path(pathname)
        if not kind:
            return
        moment = _as_kst(now if now is not None else self._clock())
        day = moment.date()
        time_text = moment.strftime("%Y-%m-%d %H:%M:%S")
        epoch = moment.timestamp()
        ip_text = str(ip or "").strip() or "-"
        token_key = str(token_id or "").strip().upper()
        account_text = str(account or "").strip().lower()
        try:
            status_code = int(status)
        except (TypeError, ValueError):
            status_code = 0

        with self._lock:
            self._roll_day_locked(day)
            if kind == "web":
                self._web_today += 1
                self._web_total += 1
            else:
                self._api_today += 1
                self._api_total += 1
                self._kind_today[kind] = self._kind_today.get(kind, 0) + 1
                self._kind_total[kind] = self._kind_total.get(kind, 0) + 1

            if ip_text != "-":
                self._ips_today.add(ip_text)
                if ip_text in self._ips_total:
                    self._ips_total.move_to_end(ip_text)
                else:
                    self._ips_total[ip_text] = True
                    while len(self._ips_total) > MAX_TRACKED_IPS:
                        self._ips_total.popitem(last=False)

            if token_key and kind not in ("web", "token_check"):
                entry = self._tokens.get(token_key)
                if entry is None:
                    entry = {
                        "tokenId": token_key,
                        "account": account_text,
                        "expiresAt": str(expires_at or "-"),
                        "firstSeen": time_text,
                        "lastSeen": time_text,
                        "_lastSeenTs": epoch,
                        "requests": 0,
                        "addressRequests": 0,
                        "tileRequests": 0,
                        "lastIp": ip_text,
                    }
                    self._tokens[token_key] = entry
                    while len(self._tokens) > MAX_TRACKED_TOKENS:
                        self._tokens.popitem(last=False)
                else:
                    self._tokens.move_to_end(token_key)
                    if expires_at:
                        entry["expiresAt"] = str(expires_at)
                if account_text:
                    entry["account"] = account_text
                entry["requests"] += 1
                entry["lastSeen"] = time_text
                entry["_lastSeenTs"] = epoch
                entry["lastIp"] = ip_text
                if kind == "address":
                    entry["addressRequests"] += 1
                if kind == "tile":
                    entry["tileRequests"] += 1

            if kind not in RECENT_LOG_EXCLUDED_KINDS:
                self._recent.appendleft(
                    {
                        "time": time_text,
                        "tokenId": token_key or "-",
                        "account": account_text,
                        "kind": REQUEST_KIND_LABELS.get(kind, kind),
                        "path": str(pathname),
                        "status": status_code,
                        "ip": ip_text,
                    }
                )

    def snapshot(self, now=None):
        """화면·API 응답용 복사본. 내부 잠금을 잡고 복사한 뒤 돌려준다."""
        moment = _as_kst(now if now is not None else self._clock())
        day = moment.date()
        with self._lock:
            self._roll_day_locked(day)
            by_kind = {}
            for kind in API_REQUEST_KINDS:
                by_kind[kind] = {
                    "label": REQUEST_KIND_LABELS.get(kind, kind),
                    "today": self._kind_today.get(kind, 0),
                    "total": self._kind_total.get(kind, 0),
                }
            tokens = []
            ordered_tokens = sorted(
                self._tokens.values(),
                key=lambda item: item.get("_lastSeenTs", 0),
                reverse=True,
            )
            for entry in ordered_tokens:
                tokens.append(
                    {
                        "tokenId": entry["tokenId"],
                        "account": entry.get("account", ""),
                        "expiresAt": entry["expiresAt"],
                        "firstSeen": entry["firstSeen"],
                        "lastSeen": entry["lastSeen"],
                        "requests": entry["requests"],
                        "addressRequests": entry["addressRequests"],
                        "tileRequests": entry["tileRequests"],
                        "lastIp": entry["lastIp"],
                    }
                )
            recent = [dict(item) for item in self._recent]
            uptime = max(0, int((moment - self._started_at).total_seconds()))
            return {
                "ok": True,
                "memoryOnly": True,
                "note": STATS_MEMORY_NOTE,
                "serverStartedAt": self._started_at.strftime("%Y-%m-%d %H:%M:%S"),
                "serverTime": moment.strftime("%Y-%m-%d %H:%M:%S"),
                "uptimeSeconds": uptime,
                "today": format_date_iso(day),
                "web": {"today": self._web_today, "total": self._web_total},
                "api": {"today": self._api_today, "total": self._api_total},
                "byKind": by_kind,
                "uniqueIps": {"today": len(self._ips_today), "total": len(self._ips_total)},
                "tokens": tokens,
                "recent": recent,
                "recentLimit": RECENT_ACTIVITY_MAX,
            }


ACCESS_STATS = AccessStats()


def reset_access_stats():
    """접속 현황을 비운다(테스트·진단용)."""
    global ACCESS_STATS
    ACCESS_STATS = AccessStats()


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


ADMIN_PAGE_HTML = """<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>이용 토큰 발급</title>
<style>
 :root { color-scheme: dark; }
 * { box-sizing: border-box; }
 body { margin:0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Malgun Gothic", "Apple SD Gothic Neo", sans-serif; background:#0b1624; color:#e8f1fb; min-height:100vh; display:flex; justify-content:center; padding:24px 14px; }
 .wrap { width:100%; max-width:1200px; }
 h1 { font-size:22px; margin:0 0 6px; }
 p.sub { margin:0 0 18px; color:#9fb3c8; font-size:13.5px; line-height:1.5; }
 .card { background:#13253a; border:1px solid rgba(255,255,255,0.08); border-radius:16px; padding:18px; box-shadow:0 12px 30px rgba(0,0,0,0.35); }
 label { display:block; font-size:13px; color:#b9cbe0; margin:0 0 6px; }
 input { width:100%; height:44px; padding:0 12px; border-radius:10px; border:1px solid rgba(255,255,255,0.14); background:#0a1829; color:#fff; font-size:15px; }
 input:focus { outline:none; border-color:#4aa3ff; box-shadow:0 0 0 3px rgba(74,163,255,0.22); }
 .section { margin-top:16px; }
 .section-title { font-size:12.5px; color:#8fa7bf; margin:0 0 8px; }
 .btn-row { display:flex; flex-wrap:wrap; gap:8px; }
 button { cursor:pointer; border:1px solid rgba(255,255,255,0.12); border-radius:10px; background:#1c3a5c; color:#fff; font-size:14px; font-weight:700; padding:10px 14px; }
 button:hover { background:#24507e; }
 button:disabled { opacity:0.55; cursor:default; }
 button.quick { flex:1 1 auto; min-width:96px; }
 button.primary { background:#1d6fe8; border-color:#1d6fe8; }
 button.primary:hover { background:#2b7df5; }
 .direct-row { display:flex; gap:8px; margin-top:8px; }
 .direct-row input { flex:1; }
 .direct-row button { flex:0 0 auto; }
 .message { margin-top:14px; font-size:13.5px; min-height:20px; white-space:pre-line; }
 .message.error { color:#ff8a8a; }
 .message.ok { color:#7ddc9a; }
 .result { display:none; margin-top:16px; padding:14px; border-radius:12px; background:#0a1829; border:1px solid rgba(125,220,154,0.35); }
 .result.show { display:block; }
 .token-box { display:flex; gap:8px; align-items:center; margin:6px 0 10px; }
 .token { flex:1; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:16px; font-weight:700; letter-spacing:0.4px; color:#fff; background:#13253a; border:1px solid rgba(255,255,255,0.12); border-radius:10px; padding:11px 12px; word-break:break-all; user-select:all; }
 .meta { font-size:13px; color:#b9cbe0; line-height:1.7; }
 .meta b { color:#fff; }
 .note { margin-top:14px; font-size:12px; color:#7f97ae; line-height:1.55; }
 .stats-head { display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap; margin-top:26px; }
 .stats-head h2 { font-size:19px; margin:0; }
 .cards { display:grid; grid-template-columns:repeat(auto-fit, minmax(155px, 1fr)); gap:10px; margin-top:12px; }
 .stat { background:#13253a; border:1px solid rgba(255,255,255,0.08); border-radius:14px; padding:12px 14px; box-shadow:0 12px 30px rgba(0,0,0,0.25); }
 .stat .label { font-size:12px; color:#8fa7bf; margin:0 0 6px; }
 .stat .value { font-size:22px; font-weight:800; color:#fff; line-height:1.25; }
 .stat .value.small { font-size:14px; font-weight:700; }
 .stat .sub { font-size:11.5px; color:#9fb3c8; margin-top:5px; line-height:1.45; }
 .panel { background:#13253a; border:1px solid rgba(255,255,255,0.08); border-radius:16px; padding:16px; margin-top:12px; box-shadow:0 12px 30px rgba(0,0,0,0.35); }
 .panel h3 { font-size:14px; margin:0 0 4px; color:#dbe9f8; }
 .panel h3 .hint { font-size:11.5px; color:#7f97ae; font-weight:400; }
 .table-wrap { overflow-x:auto; margin-top:8px; }
 #svUserTable { font-size:12px; }
 #svUserTable th, #svUserTable td { padding:6px 6px; }
 #svUserTable th:nth-child(6) { white-space:normal; word-break:keep-all; line-height:1.25; }
 .sv-actions { display:grid; grid-template-columns:repeat(2, max-content); gap:4px; justify-content:start; }
 .sv-actions button { white-space:nowrap; padding:4px 8px; font-size:11.5px; line-height:1.25; border-radius:7px; }
 .sv-actions button.sv-delete-btn { grid-column:span 2; background:#7c1d1d; border-color:#c94a4a; color:#ffe1e1; font-weight:800; }
 .sv-actions button.sv-delete-btn:hover { background:#9b2626; }
 table { width:100%; border-collapse:collapse; font-size:12.5px; }
 th, td { text-align:left; padding:7px 8px; border-bottom:1px solid rgba(255,255,255,0.07); white-space:nowrap; }
 th { color:#8fa7bf; font-weight:600; font-size:12px; }
 td.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; }
 .empty { color:#7f97ae; font-size:13px; padding:12px 4px; }
 .badge { display:inline-block; padding:1px 7px; border-radius:999px; font-size:11.5px; font-weight:700; }
 .badge.ok { background:rgba(125,220,154,0.18); color:#7ddc9a; }
 .badge.warn { background:rgba(255,196,90,0.18); color:#ffc45a; }
 .badge.bad { background:rgba(255,138,138,0.2); color:#ff8a8a; }
 #accountTable tr.pending-row td { background:rgba(255,196,90,0.07); }
 .sv-sites-head { display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap; }
 .sv-sites-head h3 { font-size:15px; margin:0; color:#dbe9f8; }
 .sv-sites-head h3 .hint { font-size:11.5px; color:#7f97ae; font-weight:400; }
 .site-card { background:#0f2033; border:1px solid rgba(255,255,255,0.09); border-radius:14px; padding:13px 14px; margin-top:10px; }
 .site-head { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
 .site-name { font-size:14.5px; font-weight:800; color:#fff; }
 .site-meta { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; color:#9fb3c8; }
 .site-info { margin-top:6px; font-size:12.5px; color:#b9cbe0; line-height:1.6; word-break:break-word; }
 .site-card .btn-row { margin-top:10px; }
 .site-result { margin-top:10px; }
 .site-kv { display:grid; grid-template-columns:repeat(auto-fit, minmax(118px, 1fr)); gap:8px 12px; }
 .site-kv .k { font-size:11.5px; color:#8fa7bf; margin-bottom:2px; }
 .site-kv .v { font-size:14px; font-weight:800; color:#fff; word-break:break-word; }
 .site-kv .sub { font-size:11.5px; color:#9fb3c8; font-weight:400; margin-top:2px; }
 select { width:100%; height:44px; padding:0 10px; border-radius:10px; border:1px solid rgba(255,255,255,0.14); background:#0a1829; color:#fff; font-size:15px; }
 select:focus { outline:none; border-color:#4aa3ff; box-shadow:0 0 0 3px rgba(74,163,255,0.22); }
 .sv-site-form { background:#0f2033; border:1px solid rgba(74,163,255,0.35); border-radius:14px; padding:13px 14px; margin-top:10px; }
 .sv-site-form.hidden, .sv-site-field.hidden { display:none; }
 .sv-site-form .sv-form-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(170px, 1fr)); gap:10px; margin-top:8px; }
 .sv-site-form label { margin:0 0 4px; }
 .sv-site-form input, .sv-site-form select { height:38px; font-size:14px; }
 .sv-site-form .sv-form-hint { font-size:11.5px; color:#7f97ae; margin-top:4px; line-height:1.5; }
 .sv-site-form .sv-site-field { margin-top:10px; }
 .sv-site-form .btn-row { margin-top:12px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>🔑 이용 토큰 발급</h1>
  <p class="sub">클라우드타입 중계서버의 이용 토큰을 발급합니다.<br>발급된 토큰은 앱의 <b>설정 → 이용 토큰 설정</b>에 입력하세요.</p>
  <div class="card">
    <label for="password">관리자 비밀번호</label>
    <input id="password" type="password" placeholder="ADMIN_PASSWORD" autocomplete="current-password">

    <div class="section">
      <div class="section-title">빠른 기간 선택</div>
      <div class="btn-row">
        <button class="quick" data-days="1">1일(체험)</button>
        <button class="quick" data-days="7">7일</button>
        <button class="quick" data-days="30">30일(1개월)</button>
        <button class="quick" data-days="90">90일(3개월)</button>
        <button class="quick" data-days="365">365일(1년)</button>
      </div>
    </div>

    <div class="section">
      <div class="section-title">직접 만료일 지정</div>
      <div class="direct-row">
        <input id="expiresAt" type="date">
        <button class="primary" id="issueDirect">지정일 발급</button>
      </div>
    </div>

    <div id="message" class="message"></div>

    <div id="result" class="result">
      <div class="section-title">발급된 이용 토큰</div>
      <div class="token-box">
        <div id="token" class="token"></div>
        <button class="primary" id="copyButton">복사</button>
      </div>
      <div class="meta">만료일: <b id="expiresAtText"></b><br>남은 일수: <b id="daysLeftText"></b></div>
    </div>
  </div>

  <div class="stats-head">
    <h2>📊 접속 현황</h2>
    <button class="primary" id="statsButton">현황 새로고침</button>
  </div>
  <div class="note" style="margin-top:4px;">위 <b>관리자 비밀번호</b>를 입력한 상태에서 누르면 접속 현황을 불러옵니다.</div>
  <div id="statsMessage" class="message"></div>
  <div id="statsArea" style="display:none;">
    <div class="cards">
      <div class="stat"><div class="label">서버 시작 (KST)</div><div class="value small" id="statStarted">-</div><div class="sub" id="statUptime">-</div></div>
      <div class="stat"><div class="label">웹 앱 접속 (오늘)</div><div class="value" id="statWeb">0</div><div class="sub" id="statWebSub">누적 0</div></div>
      <div class="stat"><div class="label">API 요청 (오늘)</div><div class="value" id="statApi">0</div><div class="sub" id="statApiSub">누적 0</div></div>
      <div class="stat"><div class="label">접속 IP (오늘)</div><div class="value" id="statIps">0</div><div class="sub" id="statIpsSub">누적 0</div></div>
      <div class="stat"><div class="label">지도 타일 (오늘)</div><div class="value" id="statTiles">0</div><div class="sub" id="statTilesSub">누적 0</div></div>
    </div>
    <div class="panel">
      <h3>토큰별 사용 현황</h3>
      <div class="table-wrap">
        <table id="tokenTable">
          <thead><tr><th>토큰 ID</th><th>만료일</th><th>첫 접속</th><th>마지막 접속</th><th>요청 수</th><th>주소 검색</th><th>지도 타일</th><th>마지막 IP</th></tr></thead>
          <tbody id="tokenBody"></tbody>
        </table>
      </div>
      <div id="tokenEmpty" class="empty" style="display:none;">아직 기록된 토큰 사용이 없습니다.</div>
    </div>
    <div class="panel">
      <h3>최근 활동 <span class="hint">(최신순 최대 30건 · 지도 타일은 횟수만 집계)</span></h3>
      <div class="table-wrap">
        <table id="recentTable">
          <thead><tr><th>시각 (KST)</th><th>토큰</th><th>요청</th><th>경로</th><th>상태</th><th>IP</th></tr></thead>
          <tbody id="recentBody"></tbody>
        </table>
      </div>
      <div id="recentEmpty" class="empty" style="display:none;">아직 기록된 활동이 없습니다.</div>
    </div>
    <div class="note" id="statsNote">· 기록은 서버 메모리에만 보관되므로 서버가 재시작되면(무료 플랜은 하루 1회 자동 정지 후 재시작 포함) 모두 초기화됩니다.<br>· 지도 타일 요청은 최근 활동 표에는 남기지 않고 횟수만 집계합니다.<br>· 접속 현황은 관리자 비밀번호를 확인한 경우에만 표시됩니다.</div>
  </div>

  <div class="stats-head">
    <h2>🏢 시공사 계정 관리</h2>
    <button class="primary" id="accountsReload">계정 새로고침</button>
  </div>
  <div class="note" style="margin-top:4px;">위 <b>관리자 비밀번호</b>를 입력한 상태에서 누르면 계정 목록을 불러옵니다. 앱에서 <b>회원가입</b>한 계정은 <b>토큰 대기</b>로 강조 표시되며, <b>토큰 연결</b>을 눌러 발급한 이용 토큰을 넣어 주면 바로 이용할 수 있습니다. 시공사는 앱의 <b>이용 토큰 설정 → 시공사 로그인</b>에서 이 아이디·비밀번호로 로그인하고, 만료·변경된 이용 토큰을 직접 충전합니다.</div>
  <div id="accountsMessage" class="message"></div>
  <div class="panel">
    <h3>새 시공사 계정 만들기</h3>
    <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(170px, 1fr)); gap:10px; margin-top:10px;">
      <div><label for="accNewUsername">아이디</label><input id="accNewUsername" placeholder="영문 소문자·숫자·_·-·. 3~32자" autocomplete="off"></div>
      <div><label for="accNewPassword">비밀번호</label><input id="accNewPassword" type="password" placeholder="4자 이상" autocomplete="new-password"></div>
      <div><label for="accNewDisplayName">업체명(표시명)</label><input id="accNewDisplayName" placeholder="예: 아인에너지" autocomplete="off"></div>
      <div><label for="accNewToken">연결 토큰 (선택)</label><input id="accNewToken" placeholder="비우면 나중에 연결·충전" autocomplete="off"></div>
    </div>
    <div class="btn-row" style="margin-top:12px;">
      <button class="primary" id="accCreateButton">계정 생성</button>
    </div>
  </div>
  <div class="panel">
    <h3>시공사 계정 목록 <span class="hint">(토큰 원문·비밀번호는 표시하지 않음)</span></h3>
    <div class="table-wrap">
      <table id="accountTable">
        <thead><tr><th>업체명</th><th>아이디</th><th>이메일</th><th>연락처</th><th>연결 토큰 상태</th><th>토큰 ID</th><th>토큰 만료일</th><th>활성</th><th>마지막 로그인</th><th>관리</th></tr></thead>
        <tbody id="accountBody"></tbody>
      </table>
    </div>
    <div id="accountEmpty" class="empty" style="display:none;">아직 등록된 시공사 계정이 없습니다.</div>
  </div>

  <div class="stats-head">
    <h2>☀️ 솔라뷰 회원</h2>
    <button class="primary" id="svReload">회원 새로고침</button>
  </div>
  <div class="note" style="margin-top:4px;">위 <b>관리자 비밀번호</b>를 입력한 상태에서 누르면 솔라뷰(<b>/monitor</b>) 전용 회원 목록을 불러옵니다. 솔라뷰 회원은 설계 앱 시공사 계정과 별도 저장소에 보관되며, <b>신규 가입 회원은 승인 대기(비활성)</b> 상태로 등록됩니다. 입금 확인 후 <b>활성화</b> 및 <b>+1년 연장</b>을 눌러 주세요.</div>
  <div id="svMessage" class="message"></div>
  <div class="panel">
    <h3>솔라뷰 회원 목록 <span class="hint">(비밀번호·세션은 표시하지 않음)</span></h3>
    <div class="note" style="margin-top:6px;">연납 기준: 계정 1개 연 50,000원 (VAT 별도 · VAT 포함 55,000원, 기본 5개소까지 / 6개소 이상·대행 관리는 별도 문의)</div>
    <div class="table-wrap">
      <table id="svUserTable">
        <thead><tr><th>이름</th><th>아이디</th><th>연락처</th><th>발전소</th><th>만료일</th><th>연 요금(VAT별도)</th><th>활성</th><th>가입일</th><th>마지막 로그인</th><th>관리</th></tr></thead>
        <tbody id="svUserBody"></tbody>
      </table>
    </div>
    <div id="svUserEmpty" class="empty" style="display:none;">아직 가입한 솔라뷰 회원이 없습니다.</div>
  </div>

  <div class="panel" id="svSitesPanel" style="display:none;">
    <div class="sv-sites-head">
      <h3>🔍 발전소 보기 <span class="hint" id="svSitesTarget"></span></h3>
      <div class="btn-row">
        <button class="primary" id="svSitesAdd">+ 발전소 추가</button>
        <button class="primary" id="svSitesReload">전체 새로고침</button>
        <button id="svSitesClose">닫기</button>
      </div>
    </div>
    <div class="note" style="margin-top:6px;">관리자 <b>A/S 화면</b>입니다. 회원 비밀번호 없이 발전소를 추가·수정·삭제할 수 있고, 실시간 조회는 읽기 전용으로 기존 [실시간 조회] 버튼을 씁니다. 회원 비밀번호·세션 토큰·장비 비밀번호 원문은 표시하지 않습니다(WebBox 비밀번호는 설정 여부만).</div>
    <div id="svSitesMessage" class="message"></div>
    <div class="sv-site-form hidden" id="svSiteForm">
      <div class="sv-sites-head">
        <h3 id="svSiteFormTitle">발전소 추가</h3>
      </div>
      <div class="sv-form-grid">
        <div>
          <label for="svSiteFormName">발전소 이름</label>
          <input id="svSiteFormName" maxlength="60" placeholder="예: 봉암태양광" autocomplete="off">
        </div>
        <div>
          <label for="svSiteFormType">인버터 종류</label>
          <select id="svSiteFormType">
            <option value="kaco_wms">KACO WMS</option>
            <option value="sma_webbox">SMA WebBox</option>
            <option value="hyundaiChint">HD현대 H125 (Chint CPS)</option>
            <option value="rems">금비전자 / REMS</option>
          </select>
        </div>
        <div>
          <label for="svSiteFormHost">호스트 (DDNS 또는 공인 IP)</label>
          <input id="svSiteFormHost" placeholder="예: myhome.iptime.org" autocapitalize="none" autocomplete="off">
        </div>
        <div>
          <label for="svSiteFormPort">포트</label>
          <input id="svSiteFormPort" inputmode="numeric" placeholder="자동" autocomplete="off">
        </div>
      </div>
      <div class="sv-site-field hidden" id="svSiteFormSmaField">
        <label for="svSiteFormPassword">WebBox 비밀번호</label>
        <input id="svSiteFormPassword" type="password" autocomplete="new-password" placeholder="비밀번호">
        <div class="sv-form-hint">수정 시 비워 두면 기존에 저장된 비밀번호를 유지합니다. 기존 비밀번호는 표시하지 않습니다.</div>
      </div>
      <div class="sv-site-field hidden" id="svSiteFormChintField">
        <div class="sv-form-grid">
          <div>
            <label for="svSiteFormUnitId">Unit ID (1~247)</label>
            <input id="svSiteFormUnitId" inputmode="numeric" placeholder="기본 1" autocomplete="off">
          </div>
          <div>
            <label for="svSiteFormTransport">전송 방식</label>
            <select id="svSiteFormTransport">
              <option value="rtuOverTcp">RTU over TCP</option>
              <option value="modbusTcp">Modbus TCP</option>
            </select>
          </div>
          <div>
            <label for="svSiteFormModel">모델 메모 (선택)</label>
            <input id="svSiteFormModel" maxlength="60" placeholder="예: HD현대 H125 (HPC-125HL-V2-OU)" autocomplete="off">
          </div>
        </div>
      </div>
      <div class="sv-site-field hidden" id="svSiteFormRemsField">
        <label for="svSiteFormStationId">국번 (Station ID, 1~255)</label>
        <input id="svSiteFormStationId" inputmode="numeric" placeholder="기본 1" autocomplete="off">
      </div>
      <div id="svSiteFormMessage" class="message"></div>
      <div class="btn-row">
        <button type="button" class="primary" id="svSiteFormSave">저장</button>
        <button type="button" id="svSiteFormCancel">취소</button>
      </div>
    </div>
    <div id="svSitesList"></div>
  </div>

  <div class="note">· 토큰은 발급일 기준 지정한 일수 뒤 날짜의 23:59:59(한국시간)까지 유효합니다.<br>· 서버에 TOKEN_SECRET 이 설정된 경우에만 데이터 요청에 토큰이 필요합니다.<br>· 토큰을 잃어버리면 같은 기간으로 새로 발급받고, 기존 토큰은 서버의 REVOKED_TOKENS 로 차단할 수 있습니다.<br>· 계정에 연결된 이용 토큰이 만료돼도 시공사는 <b>시공사 로그인</b> 후 새 이용 토큰을 충전해 계속 쓸 수 있고, 발전소 목록은 계정에 보관됩니다.</div>
</div>
<script>
(function () {
  var passwordEl = document.getElementById('password');
  var expiresEl = document.getElementById('expiresAt');
  var messageEl = document.getElementById('message');
  var resultEl = document.getElementById('result');
  var tokenEl = document.getElementById('token');
  var expiresTextEl = document.getElementById('expiresAtText');
  var daysLeftTextEl = document.getElementById('daysLeftText');
  var copyButton = document.getElementById('copyButton');
  var buttons = Array.prototype.slice.call(document.querySelectorAll('button'));
  function setBusy(busy) { buttons.forEach(function (b) { b.disabled = busy; }); }
  function showMessage(text, kind) {
    messageEl.textContent = text || '';
    messageEl.className = 'message' + (kind ? ' ' + kind : '');
  }
  function showResult(data) {
    tokenEl.textContent = data.token;
    expiresTextEl.textContent = data.expiresAt;
    daysLeftTextEl.textContent = (data.daysLeft != null ? data.daysLeft + '일' : '');
    resultEl.classList.add('show');
    copyButton.textContent = '복사';
  }
  async function issue(payload) {
    var password = passwordEl.value;
    if (!password) { showMessage('관리자 비밀번호를 입력하세요.', 'error'); passwordEl.focus(); return; }
    payload.password = password;
    setBusy(true);
    showMessage('발급 중...', '');
    try {
      var response = await fetch('/admin/issue', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      var data = {};
      try { data = await response.json(); } catch (e) { data = {}; }
      if (response.ok && data.ok) {
        showResult(data);
        showMessage('이용 토큰이 발급되었습니다.', 'ok');
        await loadStats();
      } else {
        resultEl.classList.remove('show');
        showMessage(data.message || ('발급 실패 (' + response.status + ')'), 'error');
      }
    } catch (e) {
      showMessage('서버에 연결하지 못했습니다. 잠시 후 다시 시도해주세요.', 'error');
    } finally {
      setBusy(false);
    }
  }
  document.querySelectorAll('button.quick').forEach(function (button) {
    button.addEventListener('click', function () {
      var days = parseInt(button.getAttribute('data-days'), 10);
      issue({ days: days });
    });
  });
  document.getElementById('issueDirect').addEventListener('click', function () {
    if (!expiresEl.value) { showMessage('만료일을 선택하세요.', 'error'); expiresEl.focus(); return; }
    issue({ expiresAt: expiresEl.value });
  });
  passwordEl.addEventListener('keydown', function (event) {
    if (event.key === 'Enter') { issue({ days: 30 }); }
  });
  copyButton.addEventListener('click', async function () {
    var text = tokenEl.textContent || '';
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      copyButton.textContent = '복사됨';
    } catch (e) {
      var range = document.createRange();
      range.selectNodeContents(tokenEl);
      var selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      try { document.execCommand('copy'); copyButton.textContent = '복사됨'; } catch (err) { showMessage('직접 선택해서 복사해주세요.', 'error'); }
    }
  });

  var statsButton = document.getElementById('statsButton');
  var statsMessageEl = document.getElementById('statsMessage');
  var statsArea = document.getElementById('statsArea');
  var tokenBody = document.getElementById('tokenBody');
  var recentBody = document.getElementById('recentBody');
  var tokenTable = document.getElementById('tokenTable');
  var recentTable = document.getElementById('recentTable');
  var tokenEmpty = document.getElementById('tokenEmpty');
  var recentEmpty = document.getElementById('recentEmpty');
  function setStatsMessage(text, kind) {
    statsMessageEl.textContent = text || '';
    statsMessageEl.className = 'message' + (kind ? ' ' + kind : '');
  }
  function clearChildren(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
  function addCell(row, text, className) {
    var td = document.createElement('td');
    if (className) { td.className = className; }
    td.textContent = (text === null || text === undefined) ? '-' : String(text);
    row.appendChild(td);
    return td;
  }
  function formatUptime(seconds) {
    var total = parseInt(seconds, 10);
    if (!isFinite(total) || total < 0) { return ''; }
    var days = Math.floor(total / 86400);
    var hours = Math.floor((total % 86400) / 3600);
    var minutes = Math.floor((total % 3600) / 60);
    var parts = [];
    if (days) { parts.push(days + '일'); }
    if (hours) { parts.push(hours + '시간'); }
    parts.push(minutes + '분');
    return '가동 ' + parts.join(' ');
  }
  function renderStats(data) {
    statsArea.style.display = 'block';
    var web = data.web || {};
    var api = data.api || {};
    var ips = data.uniqueIps || {};
    var byKind = data.byKind || {};
    var tiles = byKind.tile || {};
    document.getElementById('statStarted').textContent = data.serverStartedAt || '-';
    document.getElementById('statUptime').textContent = formatUptime(data.uptimeSeconds) || '-';
    document.getElementById('statWeb').textContent = String(web.today || 0);
    document.getElementById('statWebSub').textContent = '누적 ' + (web.total || 0) + '회';
    document.getElementById('statApi').textContent = String(api.today || 0);
    var detail = [];
    ['address', 'data', 'land', 'kepco'].forEach(function (key) {
      var item = byKind[key];
      if (item && item.today) { detail.push(item.label.replace('지적·용도 조회', '지적/용도') + ' ' + item.today); }
    });
    document.getElementById('statApiSub').textContent = '누적 ' + (api.total || 0) + '회' + (detail.length ? ' · ' + detail.join(' / ') : '');
    document.getElementById('statIps').textContent = String(ips.today || 0);
    document.getElementById('statIpsSub').textContent = '누적 ' + (ips.total || 0) + '개';
    document.getElementById('statTiles').textContent = String(tiles.today || 0);
    document.getElementById('statTilesSub').textContent = '누적 ' + (tiles.total || 0) + '장';

    clearChildren(tokenBody);
    var tokens = data.tokens || [];
    tokens.forEach(function (item) {
      var row = document.createElement('tr');
      addCell(row, item.account ? (item.tokenId + ' · ' + item.account) : item.tokenId, 'mono');
      addCell(row, item.expiresAt, 'mono');
      addCell(row, item.firstSeen, 'mono');
      addCell(row, item.lastSeen, 'mono');
      addCell(row, item.requests);
      addCell(row, item.addressRequests);
      addCell(row, item.tileRequests);
      addCell(row, item.lastIp, 'mono');
      tokenBody.appendChild(row);
    });
    tokenTable.style.display = tokens.length ? '' : 'none';
    tokenEmpty.style.display = tokens.length ? 'none' : 'block';

    clearChildren(recentBody);
    var recent = data.recent || [];
    recent.forEach(function (item) {
      var row = document.createElement('tr');
      addCell(row, item.time, 'mono');
      addCell(row, item.account ? (item.tokenId + ' · ' + item.account) : item.tokenId, 'mono');
      addCell(row, item.kind);
      addCell(row, item.path, 'mono');
      var statusCell = addCell(row, '');
      var badge = document.createElement('span');
      var code = parseInt(item.status, 10) || 0;
      badge.className = 'badge ' + (code >= 500 ? 'bad' : (code >= 400 ? 'warn' : 'ok'));
      badge.textContent = String(item.status);
      statusCell.appendChild(badge);
      addCell(row, item.ip, 'mono');
      recentBody.appendChild(row);
    });
    recentTable.style.display = recent.length ? '' : 'none';
    recentEmpty.style.display = recent.length ? 'none' : 'block';

    var noteEl = document.getElementById('statsNote');
    clearChildren(noteEl);
    noteEl.appendChild(document.createTextNode('· 기준 시각: ' + (data.serverTime || '-') + ' (KST)'));
    noteEl.appendChild(document.createElement('br'));
    noteEl.appendChild(document.createTextNode('· ' + (data.note || '기록은 서버 메모리에만 보관되므로 서버가 재시작되면 초기화됩니다.')));
    noteEl.appendChild(document.createElement('br'));
    noteEl.appendChild(document.createTextNode('· 접속 현황은 관리자 비밀번호를 확인한 경우에만 표시됩니다.'));
  }
  async function loadStats() {
    var password = passwordEl.value;
    if (!password) { setStatsMessage('관리자 비밀번호를 입력하세요.', 'error'); passwordEl.focus(); return; }
    statsButton.disabled = true;
    setStatsMessage('접속 현황을 불러오는 중...', '');
    try {
      var response = await fetch('/admin/stats', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: password })
      });
      var data = {};
      try { data = await response.json(); } catch (e) { data = {}; }
      if (response.ok && data.ok) {
        renderStats(data);
        setStatsMessage('', '');
      } else {
        statsArea.style.display = 'none';
        setStatsMessage(data.message || ('접속 현황을 불러오지 못했습니다 (' + response.status + ')'), 'error');
      }
    } catch (e) {
      setStatsMessage('서버에 연결하지 못했습니다. 잠시 후 다시 시도해주세요.', 'error');
    } finally {
      statsButton.disabled = false;
    }
  }
  statsButton.addEventListener('click', loadStats);

  // ----- 시공사 계정 관리 -----
  var accountsMessageEl = document.getElementById('accountsMessage');
  var accountBody = document.getElementById('accountBody');
  var accountTable = document.getElementById('accountTable');
  var accountEmpty = document.getElementById('accountEmpty');
  var accountsReload = document.getElementById('accountsReload');
  var accNewUsername = document.getElementById('accNewUsername');
  var accNewPassword = document.getElementById('accNewPassword');
  var accNewDisplayName = document.getElementById('accNewDisplayName');
  var accNewToken = document.getElementById('accNewToken');
  var accCreateButton = document.getElementById('accCreateButton');
  function setAccountsMessage(text, kind) {
    accountsMessageEl.textContent = text || '';
    accountsMessageEl.className = 'message' + (kind ? ' ' + kind : '');
  }
  async function adminAccountsPost(path, payload) {
    var password = passwordEl.value;
    if (!password) { setAccountsMessage('관리자 비밀번호를 입력하세요.', 'error'); passwordEl.focus(); throw new Error('no-password'); }
    payload.adminPassword = password;
    var response = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    var data = {};
    try { data = await response.json(); } catch (e) { data = {}; }
    if (!response.ok || !data.ok) {
      throw new Error(data.message || ('요청 실패 (' + response.status + ')'));
    }
    return data;
  }
  function tokenStatusBadge(status, label) {
    var badge = document.createElement('span');
    var cls = 'ok';
    if (status === 'missing') { cls = 'warn'; }
    else if (status === 'expired' || status === 'invalid') { cls = 'bad'; }
    badge.className = 'badge ' + cls;
    badge.textContent = label || status || '-';
    return badge;
  }
  function renderAccounts(accounts) {
    clearChildren(accountBody);
    (accounts || []).forEach(function (item) {
      var row = document.createElement('tr');
      if (item.tokenStatus === 'missing') { row.className = 'pending-row'; }
      addCell(row, item.displayName || '-');
      addCell(row, item.username || '-', 'mono');
      addCell(row, item.email || '-', 'mono');
      addCell(row, item.phone || '-', 'mono');
      var tokenCell = addCell(row, '');
      var pendingLabel = (item.tokenStatus === 'missing' && item.selfRegistered) ? '토큰 대기' : item.label;
      tokenCell.appendChild(tokenStatusBadge(item.tokenStatus, pendingLabel));
      addCell(row, item.tokenId || '-', 'mono');
      addCell(row, item.expiresAt || '-', 'mono');
      var activeCell = addCell(row, '');
      var activeBadge = document.createElement('span');
      activeBadge.className = 'badge ' + (item.active ? 'ok' : 'bad');
      activeBadge.textContent = item.active ? '활성' : '비활성';
      activeCell.appendChild(activeBadge);
      addCell(row, item.lastLoginAt || '-', 'mono');
      var actionCell = addCell(row, '');
      var actions = document.createElement('div');
      actions.className = 'btn-row';
      var tokenBtn = document.createElement('button');
      tokenBtn.textContent = item.tokenStatus === 'missing' ? '토큰 연결' : '토큰 변경';
      tokenBtn.addEventListener('click', function () { changeAccountToken(item); });
      actions.appendChild(tokenBtn);
      var pwBtn = document.createElement('button');
      pwBtn.textContent = '비번 변경';
      pwBtn.addEventListener('click', function () { changeAccountPassword(item); });
      actions.appendChild(pwBtn);
      var activeBtn = document.createElement('button');
      activeBtn.textContent = item.active ? '비활성화' : '활성화';
      activeBtn.addEventListener('click', function () { toggleAccountActive(item); });
      actions.appendChild(activeBtn);
      var deleteBtn = document.createElement('button');
      deleteBtn.textContent = '삭제';
      deleteBtn.addEventListener('click', function () { deleteAccount(item); });
      actions.appendChild(deleteBtn);
      actionCell.appendChild(actions);
      accountBody.appendChild(row);
    });
    accountTable.style.display = (accounts && accounts.length) ? '' : 'none';
    accountEmpty.style.display = (accounts && accounts.length) ? 'none' : 'block';
  }
  async function loadAccounts() {
    var password = passwordEl.value;
    if (!password) { setAccountsMessage('관리자 비밀번호를 입력하세요.', 'error'); passwordEl.focus(); return; }
    accountsReload.disabled = true;
    setAccountsMessage('계정 목록을 불러오는 중...', '');
    try {
      var data = await adminAccountsPost('/admin/accounts/list', {});
      renderAccounts(data.accounts || []);
      setAccountsMessage('', '');
    } catch (e) {
      accountTable.style.display = 'none';
      accountEmpty.style.display = 'none';
      setAccountsMessage(e.message === 'no-password' ? '관리자 비밀번호를 입력하세요.' : ('계정 목록을 불러오지 못했습니다: ' + e.message), 'error');
    } finally {
      accountsReload.disabled = false;
    }
  }
  async function createAccount() {
    var username = (accNewUsername.value || '').trim().toLowerCase();
    var password = accNewPassword.value || '';
    if (!username) { setAccountsMessage('아이디를 입력하세요.', 'error'); accNewUsername.focus(); return; }
    if (!password) { setAccountsMessage('비밀번호를 입력하세요.', 'error'); accNewPassword.focus(); return; }
    accCreateButton.disabled = true;
    try {
      await adminAccountsPost('/admin/accounts/create', {
        username: username,
        password: password,
        displayName: (accNewDisplayName.value || '').trim(),
        token: (accNewToken.value || '').trim() || null
      });
      accNewUsername.value = '';
      accNewPassword.value = '';
      accNewDisplayName.value = '';
      accNewToken.value = '';
      setAccountsMessage('시공사 계정이 생성되었습니다: ' + username, 'ok');
      await loadAccounts();
    } catch (e) {
      setAccountsMessage(e.message === 'no-password' ? '관리자 비밀번호를 입력하세요.' : ('계정을 만들지 못했습니다: ' + e.message), 'error');
    } finally {
      accCreateButton.disabled = false;
    }
  }
  async function changeAccountToken(item) {
    var value = window.prompt((item.username + ' 계정에 연결할 이용 토큰을 입력하세요.\\n비워 두고 확인을 누르면 토큰 연결을 해제합니다.'), '');
    if (value === null) { return; }
    try {
      await adminAccountsPost('/admin/accounts/update', { username: item.username, token: value.trim() });
      setAccountsMessage(value.trim() ? ('토큰을 연결했습니다: ' + item.username) : ('토큰 연결을 해제했습니다: ' + item.username), 'ok');
      await loadAccounts();
    } catch (e) {
      setAccountsMessage('토큰을 변경하지 못했습니다: ' + e.message, 'error');
    }
  }
  async function changeAccountPassword(item) {
    var value = window.prompt((item.username + ' 계정의 새 비밀번호를 입력하세요. (4자 이상)'), '');
    if (value === null) { return; }
    if (!value) { setAccountsMessage('새 비밀번호를 입력해주세요.', 'error'); return; }
    try {
      await adminAccountsPost('/admin/accounts/update', { username: item.username, password: value });
      setAccountsMessage('비밀번호를 변경했습니다: ' + item.username, 'ok');
      await loadAccounts();
    } catch (e) {
      setAccountsMessage('비밀번호를 변경하지 못했습니다: ' + e.message, 'error');
    }
  }
  async function toggleAccountActive(item) {
    try {
      await adminAccountsPost('/admin/accounts/update', { username: item.username, active: !item.active });
      setAccountsMessage((item.active ? '비활성화했습니다: ' : '활성화했습니다: ') + item.username, 'ok');
      await loadAccounts();
    } catch (e) {
      setAccountsMessage('활성 상태를 변경하지 못했습니다: ' + e.message, 'error');
    }
  }
  async function deleteAccount(item) {
    if (!window.confirm((item.username + ' 계정을 삭제할까요? 이 계정의 로그인과 토큰 연결이 사라집니다.'))) { return; }
    try {
      await adminAccountsPost('/admin/accounts/delete', { username: item.username });
      setAccountsMessage('계정을 삭제했습니다: ' + item.username, 'ok');
      await loadAccounts();
    } catch (e) {
      setAccountsMessage('계정을 삭제하지 못했습니다: ' + e.message, 'error');
    }
  }
  accCreateButton.addEventListener('click', createAccount);
  accountsReload.addEventListener('click', loadAccounts);
  accNewPassword.addEventListener('keydown', function (event) {
    if (event.key === 'Enter') { createAccount(); }
  });

  // ----- 솔라뷰 회원 관리 -----
  var svMessageEl = document.getElementById('svMessage');
  var svUserBody = document.getElementById('svUserBody');
  var svUserTable = document.getElementById('svUserTable');
  var svUserEmpty = document.getElementById('svUserEmpty');
  var svReload = document.getElementById('svReload');
  function setSvMessage(text, kind) {
    svMessageEl.textContent = text || '';
    svMessageEl.className = 'message' + (kind ? ' ' + kind : '');
  }
  async function adminSolarviewPost(path, payload) {
    var password = passwordEl.value;
    if (!password) { setSvMessage('관리자 비밀번호를 입력하세요.', 'error'); passwordEl.focus(); throw new Error('no-password'); }
    payload.adminPassword = password;
    var response = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    var data = {};
    try { data = await response.json(); } catch (e) { data = {}; }
    if (!response.ok || !data.ok) {
      throw new Error(data.message || ('요청 실패 (' + response.status + ')'));
    }
    return data;
  }
  function renderSolarviewUsers(users) {
    clearChildren(svUserBody);
    (users || []).forEach(function (item) {
      var row = document.createElement('tr');
      addCell(row, item.displayName || '-');
      addCell(row, item.username || '-', 'mono');
      addCell(row, item.phone || '-', 'mono');
      addCell(row, item.siteCount != null ? item.siteCount + '개' : '-');
      var expiryCell = addCell(row, '');
      if (!item.expiresAt) {
        expiryCell.textContent = '미설정(무제한)';
      } else {
        expiryCell.className = 'mono';
        expiryCell.textContent = item.expiresAt;
        var expiryBadge = document.createElement('span');
        if (item.isExpired) {
          expiryBadge.className = 'badge bad';
          expiryBadge.textContent = '만료';
        } else {
          expiryBadge.className = 'badge ' + (item.daysLeft != null && item.daysLeft <= 30 ? 'warn' : 'ok');
          expiryBadge.textContent = 'D-' + (item.daysLeft != null ? item.daysLeft : '-');
        }
        expiryCell.appendChild(document.createTextNode(' '));
        expiryCell.appendChild(expiryBadge);
      }
      var feeCell = addCell(row, '');
      if (item.annualFeeExVat == null || item.annualFeeExVat <= 0) {
        feeCell.textContent = '—';
      } else {
        feeCell.textContent = Number(item.annualFeeExVat).toLocaleString('ko-KR') + '원';
      }
      var activeCell = addCell(row, '');
      var activeBadge = document.createElement('span');
      activeBadge.className = 'badge ' + (item.active ? 'ok' : 'bad');
      activeBadge.textContent = item.active ? '활성' : '대기/비활성';
      activeCell.appendChild(activeBadge);
      addCell(row, item.createdAt || '-', 'mono');
      addCell(row, item.lastLoginAt || '-', 'mono');
      var actionCell = addCell(row, '');
      var actions = document.createElement('div');
      actions.className = 'sv-actions';
      var activeBtn = document.createElement('button');
      activeBtn.textContent = item.active ? '비활성화' : '활성화';
      activeBtn.addEventListener('click', function () { toggleSolarviewUser(item); });
      actions.appendChild(activeBtn);
      var extendBtn = document.createElement('button');
      extendBtn.textContent = '+1년 연장';
      extendBtn.addEventListener('click', function () { extendSolarviewUser(item); });
      actions.appendChild(extendBtn);
      var setDateBtn = document.createElement('button');
      setDateBtn.textContent = '만료일 설정';
      setDateBtn.addEventListener('click', function () { setSolarviewExpiry(item); });
      actions.appendChild(setDateBtn);
      var sitesBtn = document.createElement('button');
      sitesBtn.textContent = '발전소 보기';
      sitesBtn.addEventListener('click', function () { openSolarviewSites(item, false); });
      actions.appendChild(sitesBtn);
      var deleteBtn = document.createElement('button');
      deleteBtn.textContent = '회원 삭제';
      deleteBtn.className = 'sv-delete-btn';
      deleteBtn.addEventListener('click', function () { deleteSolarviewUser(item); });
      actions.appendChild(deleteBtn);
      actionCell.appendChild(actions);
      svUserBody.appendChild(row);
    });
    svUserTable.style.display = (users && users.length) ? '' : 'none';
    svUserEmpty.style.display = (users && users.length) ? 'none' : 'block';
  }
  async function loadSolarviewUsers() {
    var password = passwordEl.value;
    if (!password) { setSvMessage('관리자 비밀번호를 입력하세요.', 'error'); passwordEl.focus(); return; }
    svReload.disabled = true;
    setSvMessage('솔라뷰 회원 목록을 불러오는 중...', '');
    try {
      var data = await adminSolarviewPost('/admin/solarview/list', {});
      renderSolarviewUsers(data.users || []);
      setSvMessage('', '');
    } catch (e) {
      svUserTable.style.display = 'none';
      svUserEmpty.style.display = 'none';
      setSvMessage(e.message === 'no-password' ? '관리자 비밀번호를 입력하세요.' : ('솔라뷰 회원 목록을 불러오지 못했습니다: ' + e.message), 'error');
    } finally {
      svReload.disabled = false;
    }
  }
  async function toggleSolarviewUser(item) {
    try {
      await adminSolarviewPost('/admin/solarview/update', { username: item.username, active: !item.active });
      setSvMessage((item.active ? '비활성화했습니다: ' : '활성화했습니다: ') + item.username, 'ok');
      await loadSolarviewUsers();
    } catch (e) {
      setSvMessage('활성 상태를 변경하지 못했습니다: ' + e.message, 'error');
    }
  }
  function solarviewExpiryText(data) {
    if (!data || !data.expiresAt) { return '미설정(무제한)'; }
    if (data.isExpired) { return data.expiresAt + ' (만료)'; }
    return data.expiresAt + (data.daysLeft != null ? ' (D-' + data.daysLeft + ')' : '');
  }
  async function extendSolarviewUser(item) {
    if (!window.confirm(item.username + ' 회원의 이용 만료일을 1년 연장할까요?\\n현재: ' + solarviewExpiryText(item))) { return; }
    try {
      var data = await adminSolarviewPost('/admin/solarview/subscription', { username: item.username, action: 'extend_year', years: 1 });
      setSvMessage('1년 연장했습니다: ' + item.username + ' → ' + solarviewExpiryText(data), 'ok');
      await loadSolarviewUsers();
    } catch (e) {
      setSvMessage('만료일을 연장하지 못했습니다: ' + e.message, 'error');
    }
  }
  async function setSolarviewExpiry(item) {
    var input = window.prompt(item.username + ' 회원의 만료일(YYYY-MM-DD)을 입력하세요.\\n비워 두고 확인하면 만료일을 해제(무제한)합니다.', item.expiresAt || '');
    if (input === null) { return; }
    var text = String(input).trim();
    if (!text) {
      if (!window.confirm(item.username + ' 회원의 만료일을 해제(무제한)할까요?')) { return; }
      try {
        var cleared = await adminSolarviewPost('/admin/solarview/subscription', { username: item.username, action: 'clear' });
        setSvMessage('만료일을 해제했습니다: ' + item.username + ' → ' + solarviewExpiryText(cleared), 'ok');
        await loadSolarviewUsers();
      } catch (e) {
        setSvMessage('만료일을 해제하지 못했습니다: ' + e.message, 'error');
      }
      return;
    }
    if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(text)) {
      setSvMessage('만료일은 YYYY-MM-DD 형식으로 입력하세요.', 'error');
      return;
    }
    try {
      var saved = await adminSolarviewPost('/admin/solarview/subscription', { username: item.username, action: 'set_date', expiresAt: text });
      setSvMessage('만료일을 설정했습니다: ' + item.username + ' → ' + solarviewExpiryText(saved), 'ok');
      await loadSolarviewUsers();
    } catch (e) {
      setSvMessage('만료일을 설정하지 못했습니다: ' + e.message, 'error');
    }
  }
  async function deleteSolarviewUser(item) {
    var username = item.username || '';
    var displayName = item.displayName || '';
    if (!window.confirm("'" + username + "' (" + displayName + ") 회원을 삭제하시겠습니까?\\n\\n등록된 발전소, 세션, 만료일 기록도 함께 삭제됩니다.")) { return; }
    if (!window.confirm("[최종 확인] 영구 삭제되며 복구할 수 없습니다.\\n정말 '" + username + "' 회원을 영구 삭제할까요?")) { return; }
    setSvMessage('회원을 삭제하는 중...', '');
    try {
      await adminSolarviewPost('/admin/solarview/delete', { username: username });
      if (svSitesState.user && svSitesState.user.username === username) { closeSolarviewSitesPanel(); }
      await loadSolarviewUsers();
      setSvMessage('회원을 영구 삭제했습니다: ' + username, 'ok');
    } catch (e) {
      setSvMessage(e.message === 'no-password' ? '관리자 비밀번호를 입력하세요.' : ('회원을 삭제하지 못했습니다: ' + e.message), 'error');
    }
  }
  svReload.addEventListener('click', loadSolarviewUsers);

  // ----- 관리자 읽기 전용: 솔라뷰 회원 발전소 보기 -----
  var svSitesPanel = document.getElementById('svSitesPanel');
  var svSitesTarget = document.getElementById('svSitesTarget');
  var svSitesReload = document.getElementById('svSitesReload');
  var svSitesClose = document.getElementById('svSitesClose');
  var svSitesMessage = document.getElementById('svSitesMessage');
  var svSitesList = document.getElementById('svSitesList');
  var svSitesState = { user: null, sites: [], cards: [], seq: 0, editingId: '' };
  var SV_SITE_TYPE_LABELS = {
    kaco_wms: 'KACO WMS',
    sma_webbox: 'SMA WebBox',
    hyundaiChint: 'HD현대 H125',
    rems: '금비전자·REMS'
  };
  function setSvSitesMessage(text, kind) {
    svSitesMessage.textContent = text || '';
    svSitesMessage.className = 'message' + (kind ? ' ' + kind : '');
  }
  function svNum(v) {
    if (v === null || v === undefined || v === '') { return null; }
    var n = Number(v);
    return isFinite(n) ? n : null;
  }
  function svFixed(v, digits) {
    var n = svNum(v);
    return n === null ? '—' : n.toFixed(digits);
  }
  function svKwh(v, digits) {
    var n = svNum(v);
    return n === null ? '—' : n.toFixed(digits) + ' kWh';
  }
  function svSiteUnitText(site) {
    if (site.type === 'hyundaiChint') {
      return 'Unit ID ' + (site.unitId != null ? site.unitId : 1) + ' · ' + (site.modbusTransport === 'modbusTcp' ? 'Modbus TCP' : 'RTU over TCP');
    }
    if (site.type === 'rems') { return '국번 ' + (site.unitId != null ? site.unitId : 1); }
    return '—';
  }
  function svAddKv(grid, label, value, sub, color) {
    var box = document.createElement('div');
    var k = document.createElement('div');
    k.className = 'k';
    k.textContent = label;
    var v = document.createElement('div');
    v.className = 'v';
    v.textContent = value;
    if (color) { v.style.color = color; }
    box.appendChild(k);
    box.appendChild(v);
    if (sub) {
      var s = document.createElement('div');
      s.className = 'sub';
      s.textContent = sub;
      box.appendChild(s);
    }
    grid.appendChild(box);
  }
  function showSiteResult(box, info, errorText) {
    clearChildren(box);
    if (errorText) {
      var msg = document.createElement('div');
      msg.className = 'message error';
      msg.style.marginTop = '0';
      msg.textContent = '조회 오류: ' + errorText;
      box.appendChild(msg);
      return;
    }
    var grid = document.createElement('div');
    grid.className = 'site-kv';
    svAddKv(grid, '현재 출력', info.power, info.powerSub, '');
    svAddKv(grid, '금일', info.today, info.todaySub, '');
    svAddKv(grid, '누적', info.total, '', '');
    svAddKv(grid, '상태', info.status, info.statusSub, info.statusColor);
    svAddKv(grid, '고장 여부', info.fault, '', info.faultColor);
    svAddKv(grid, '조회 시각', info.fetchedAt || '—', info.cached ? '20초 캐시' : '', '');
    box.appendChild(grid);
  }
  function svParseKaco(stData, ydData) {
    var s = (stData && stData.status) || {};
    var y = (ydData && ydData.yield) || {};
    var level = Number(s.fault_level || 0);
    var faultIds = Array.isArray(s.fault_ids) ? s.fault_ids : [];
    return {
      power: svFixed(s.pv_power_kw, 2) + ' kW',
      powerSub: '계통 ' + svFixed(s.grid_power_kw, 2) + ' kW',
      today: svKwh(y.today_kwh, 1),
      total: svKwh(y.total_kwh, 1),
      status: level >= 2 ? '고장' : (level === 1 ? '주의' : '정상'),
      statusSub: s.product_info || '',
      statusColor: level >= 2 ? '#ff8a8a' : (level === 1 ? '#ffc45a' : '#7ddc9a'),
      fault: faultIds.length ? ('있음 · 코드 ' + faultIds.join(', ')) : '없음',
      faultColor: (faultIds.length || level >= 2) ? '#ff8a8a' : '#7ddc9a',
      fetchedAt: (stData && stData.fetchedAt) || '',
      cached: !!(stData && stData.cached)
    };
  }
  function svSmaChannels(list) {
    var out = [];
    if (!Array.isArray(list)) { return out; }
    list.forEach(function (item) {
      if (!item || typeof item !== 'object') { return; }
      var meta = String(item.meta === undefined || item.meta === null ? '' : item.meta).trim();
      if (!meta) { return; }
      out.push({ meta: meta, value: item.value, unit: item.unit });
    });
    return out;
  }
  function svSmaPick(channels, metas) {
    var map = {};
    channels.forEach(function (c) { map[c.meta] = c; });
    for (var i = 0; i < metas.length; i++) {
      if (map[metas[i]]) { return map[metas[i]]; }
    }
    return null;
  }
  function svSmaToKw(c) {
    if (!c) { return null; }
    var v = svNum(String(c.value === undefined || c.value === null ? '' : c.value).trim().replace(',', '.'));
    if (v === null) { return null; }
    var unit = String(c.unit || '').trim().toLowerCase();
    if (unit === 'kw') { return v; }
    if (unit === 'mw') { return v * 1000; }
    if (unit === 'gw') { return v * 1000000; }
    return v / 1000;
  }
  function svSmaToKwh(c) {
    if (!c) { return null; }
    var v = svNum(String(c.value === undefined || c.value === null ? '' : c.value).trim().replace(',', '.'));
    if (v === null) { return null; }
    var unit = String(c.unit || '').trim().toLowerCase();
    if (unit === 'mwh') { return v * 1000; }
    if (unit === 'gwh') { return v * 1000000; }
    if (unit === 'wh') { return v / 1000; }
    return v;
  }
  function svParseSma(res) {
    var overviewResult = (res && res.result) || {};
    var channels = svSmaChannels(overviewResult.overview);
    var power = svSmaToKw(svSmaPick(channels, ['GriPwr', 'Pac']));
    var today = svSmaToKwh(svSmaPick(channels, ['GriEgyTdy', 'E-Tdy']));
    var total = svSmaToKwh(svSmaPick(channels, ['GriEgyTot', 'E-Total']));
    var op = String((svSmaPick(channels, ['OpStt']) || {}).value || '').trim();
    var msg = String((svSmaPick(channels, ['Msg']) || {}).value || '').trim();
    var msgBad = !!msg && ['ok', 'none', 'null'].indexOf(msg.toLowerCase()) < 0;
    var stLower = op.toLowerCase();
    var stBad = msgBad || stLower.indexOf('error') >= 0 || stLower.indexOf('fault') >= 0 || stLower.indexOf('stör') >= 0 || stLower.indexOf('stoer') >= 0;
    var statusText = stBad ? '이상' : ((power || 0) > 0.05 ? '발전 중' : '대기');
    return {
      power: power === null ? '—' : power.toFixed(2) + ' kW',
      powerSub: op ? ('OpStt ' + op) : '',
      today: today === null ? '—' : today.toFixed(1) + ' kWh',
      total: total === null ? '—' : total.toFixed(1) + ' kWh',
      status: statusText,
      statusSub: msgBad ? ('메시지: ' + msg) : '',
      statusColor: stBad ? '#ffc45a' : ((power || 0) > 0.05 ? '#7ddc9a' : ''),
      fault: msgBad ? ('메시지: ' + msg) : '없음',
      faultColor: msgBad ? '#ffc45a' : '#7ddc9a',
      fetchedAt: (res && res.fetchedAt) || '',
      cached: !!(res && res.cached)
    };
  }
  function svParseChint(res) {
    var s = (res && res.status) || {};
    var mode = Number(s.mode || 0);
    var isFault = (mode & 0x8000) !== 0;
    var isCheck = (mode & 0x4000) !== 0;
    var labels = Array.isArray(s.modeLabels) ? s.modeLabels : [];
    return {
      power: svFixed(s.pacKw, 2) + ' kW',
      powerSub: 'DC ' + svFixed(s.pdcKw, 2) + ' kW',
      today: svKwh(s.dailyKwh, 1),
      total: svKwh(s.totalKwh, 1),
      status: isFault ? '고장' : (s.modeLabel || (isCheck ? '확인 필요' : '—')),
      statusSub: s.modeHex || '',
      statusColor: isFault ? '#ff8a8a' : (isCheck ? '#ffc45a' : '#7ddc9a'),
      fault: isFault ? ('있음 · ' + (labels.length ? labels.join(', ') : '고장 플래그')) : '없음',
      faultColor: isFault ? '#ff8a8a' : '#7ddc9a',
      fetchedAt: (res && res.fetchedAt) || '',
      cached: !!(res && res.cached)
    };
  }
  function svParseRems(res) {
    var s = (res && res.status) || {};
    var isFault = !!s.isFault;
    var operating = s.isOperating !== false;
    var labels = Array.isArray(s.faultEventLabels) ? s.faultEventLabels : (Array.isArray(s.faultLabels) ? s.faultLabels : []);
    return {
      power: svFixed(s.outputPowerKw, 2) + ' kW',
      powerSub: 'PV ' + svFixed(s.pvPowerKw, 2) + ' kW',
      today: '—',
      todaySub: 'REMS는 누적만 제공',
      total: svKwh(s.totalKwh, 1),
      status: s.statusText || (isFault ? '고장' : (operating ? '운전 중' : '미작동')),
      statusSub: s.statusSub || '',
      statusColor: isFault ? '#ff8a8a' : (operating ? '#7ddc9a' : '#ffc45a'),
      fault: isFault ? ('있음 · ' + (labels.length ? labels.join(', ') : (s.faultHex || '고장'))) : '없음',
      faultColor: isFault ? '#ff8a8a' : '#7ddc9a',
      fetchedAt: (res && res.fetchedAt) || '',
      cached: !!(res && res.cached)
    };
  }
  async function queryAdminSite(site, force) {
    var username = svSitesState.user ? svSitesState.user.username : '';
    var forceFlag = force ? true : undefined;
    if (site.type === 'sma_webbox') {
      var smaRes = await adminSolarviewPost('/admin/solarview/query', {
        username: username, siteId: site.id, proc: 'GetPlantOverview', force: forceFlag
      });
      return svParseSma(smaRes);
    }
    if (site.type === 'hyundaiChint') {
      var chintRes = await adminSolarviewPost('/admin/solarview/query', {
        username: username, siteId: site.id, force: forceFlag
      });
      return svParseChint(chintRes);
    }
    if (site.type === 'rems') {
      var remsRes = await adminSolarviewPost('/admin/solarview/query', {
        username: username, siteId: site.id, force: forceFlag
      });
      return svParseRems(remsRes);
    }
    var stRes = await adminSolarviewPost('/admin/solarview/query', {
      username: username, siteId: site.id, command: 1, force: forceFlag
    });
    var ydRes = await adminSolarviewPost('/admin/solarview/query', {
      username: username, siteId: site.id, command: 100, force: forceFlag
    });
    return svParseKaco(stRes, ydRes);
  }
  function refreshSiteCard(card, force) {
    var button = card.button;
    var box = card.resultBox;
    button.disabled = true;
    clearChildren(box);
    var wait = document.createElement('div');
    wait.className = 'empty';
    wait.style.padding = '4px 0';
    wait.textContent = '조회 중...';
    box.appendChild(wait);
    return queryAdminSite(card.site, force).then(function (info) {
      showSiteResult(box, info, '');
      button.disabled = false;
    }, function (e) {
      showSiteResult(box, null, (e && e.message) ? e.message : '조회하지 못했습니다.');
      button.disabled = false;
    });
  }
  function renderSolarviewSites() {
    clearChildren(svSitesList);
    svSitesState.cards = [];
    if (!svSitesState.sites.length) { return; }
    svSitesState.sites.forEach(function (site) {
      var typeLabel = SV_SITE_TYPE_LABELS[site.type] || site.type || '-';
      var hostPort = (site.host || '-') + ':' + (site.port != null ? site.port : '-');
      var cardEl = document.createElement('div');
      cardEl.className = 'site-card';
      var head = document.createElement('div');
      head.className = 'site-head';
      var nameEl = document.createElement('span');
      nameEl.className = 'site-name';
      nameEl.textContent = site.name || site.id || '발전소';
      head.appendChild(nameEl);
      var typeBadge = document.createElement('span');
      typeBadge.className = 'badge warn';
      typeBadge.textContent = typeLabel;
      head.appendChild(typeBadge);
      var metaEl = document.createElement('span');
      metaEl.className = 'site-meta';
      metaEl.textContent = hostPort;
      head.appendChild(metaEl);
      cardEl.appendChild(head);
      var infoEl = document.createElement('div');
      infoEl.className = 'site-info';
      infoEl.textContent = '종류: ' + typeLabel + ' · 주소: ' + hostPort
        + ' · 국번: ' + svSiteUnitText(site)
        + (site.model ? ' · 모델: ' + site.model : '')
        + (site.type === 'sma_webbox' ? ' · WebBox 비밀번호: ' + (site.hasPassword ? '설정됨(숨김)' : '없음') : '');
      cardEl.appendChild(infoEl);
      var btnRow = document.createElement('div');
      btnRow.className = 'btn-row';
      var queryBtn = document.createElement('button');
      queryBtn.className = 'primary';
      queryBtn.textContent = '실시간 조회';
      btnRow.appendChild(queryBtn);
      var editBtn = document.createElement('button');
      editBtn.textContent = '수정';
      editBtn.addEventListener('click', function () { svOpenSiteForm(site); });
      btnRow.appendChild(editBtn);
      var deleteBtn = document.createElement('button');
      deleteBtn.textContent = '삭제';
      deleteBtn.addEventListener('click', function () { svDeleteSite(site); });
      btnRow.appendChild(deleteBtn);
      cardEl.appendChild(btnRow);
      var resultBox = document.createElement('div');
      resultBox.className = 'site-result';
      cardEl.appendChild(resultBox);
      var card = { site: site, button: queryBtn, resultBox: resultBox };
      queryBtn.addEventListener('click', function () { refreshSiteCard(card, true); });
      svSitesState.cards.push(card);
      svSitesList.appendChild(cardEl);
    });
  }
  async function queryAllAdminSites(force) {
    var seq = svSitesState.seq;
    var cards = svSitesState.cards.slice();
    for (var i = 0; i < cards.length; i++) {
      if (seq !== svSitesState.seq) { return; }
      await refreshSiteCard(cards[i], force);
    }
  }
  // ----- 관리자 발전소 추가·수정·삭제 폼 (인라인 · textContent/createElement 만 사용) -----
  var svSitesAdd = document.getElementById('svSitesAdd');
  var svSiteForm = document.getElementById('svSiteForm');
  var svSiteFormTitle = document.getElementById('svSiteFormTitle');
  var svSiteFormName = document.getElementById('svSiteFormName');
  var svSiteFormType = document.getElementById('svSiteFormType');
  var svSiteFormHost = document.getElementById('svSiteFormHost');
  var svSiteFormPort = document.getElementById('svSiteFormPort');
  var svSiteFormSmaField = document.getElementById('svSiteFormSmaField');
  var svSiteFormPassword = document.getElementById('svSiteFormPassword');
  var svSiteFormChintField = document.getElementById('svSiteFormChintField');
  var svSiteFormUnitId = document.getElementById('svSiteFormUnitId');
  var svSiteFormTransport = document.getElementById('svSiteFormTransport');
  var svSiteFormModel = document.getElementById('svSiteFormModel');
  var svSiteFormRemsField = document.getElementById('svSiteFormRemsField');
  var svSiteFormStationId = document.getElementById('svSiteFormStationId');
  var svSiteFormMessage = document.getElementById('svSiteFormMessage');
  var svSiteFormSave = document.getElementById('svSiteFormSave');
  var svSiteFormCancel = document.getElementById('svSiteFormCancel');
  function setSvSiteFormMessage(text, kind) {
    svSiteFormMessage.textContent = text || '';
    svSiteFormMessage.className = 'message' + (kind ? ' ' + kind : '');
  }
  function svSiteDefaultPort(type) {
    if (type === 'sma_webbox') { return 80; }
    if (type === 'hyundaiChint') { return 502; }
    if (type === 'rems') { return 8234; }
    return 81;
  }
  function svUpdateSiteFormFields() {
    var type = svSiteFormType.value;
    svSiteFormSmaField.className = 'sv-site-field' + (type === 'sma_webbox' ? '' : ' hidden');
    svSiteFormChintField.className = 'sv-site-field' + (type === 'hyundaiChint' ? '' : ' hidden');
    svSiteFormRemsField.className = 'sv-site-field' + (type === 'rems' ? '' : ' hidden');
    svSiteFormPort.placeholder = '자동 (' + svSiteDefaultPort(type) + ')';
  }
  function svOpenSiteForm(site) {
    if (!svSitesState.user) { return; }
    var editing = !!site;
    svSitesState.editingId = editing ? String(site.id || '') : '';
    svSiteFormTitle.textContent = editing ? '발전소 수정' : '발전소 추가';
    svSiteFormName.value = editing ? (site.name || '') : '';
    svSiteFormType.value = editing && SV_SITE_TYPE_LABELS[site.type] ? site.type : 'kaco_wms';
    svSiteFormHost.value = editing ? (site.host || '') : '';
    svSiteFormPort.value = editing && site.port != null ? String(site.port) : '';
    svSiteFormPassword.value = '';
    svSiteFormPassword.placeholder = editing && site.hasPassword ? '비워 두면 기존 비밀번호 유지' : '비밀번호';
    svSiteFormUnitId.value = editing && site.type === 'hyundaiChint' && site.unitId != null ? String(site.unitId) : '';
    svSiteFormTransport.value = editing && site.modbusTransport === 'modbusTcp' ? 'modbusTcp' : 'rtuOverTcp';
    svSiteFormModel.value = editing ? (site.model || '') : '';
    svSiteFormStationId.value = editing && site.type === 'rems' && site.unitId != null ? String(site.unitId) : '';
    svUpdateSiteFormFields();
    setSvSiteFormMessage('', '');
    svSiteForm.className = 'sv-site-form';
    if (svSiteForm.scrollIntoView) { svSiteForm.scrollIntoView({ block: 'nearest' }); }
    svSiteFormName.focus();
  }
  function svCloseSiteForm() {
    svSitesState.editingId = '';
    svSiteForm.className = 'sv-site-form hidden';
    setSvSiteFormMessage('', '');
  }
  function svApplyAdminSites(data) {
    svSitesState.sites = (data && data.sites) ? data.sites : [];
    renderSolarviewSites();
    if (!svSitesState.sites.length) {
      setSvSitesMessage('이 회원은 등록한 발전소가 없습니다.', '');
    }
  }
  async function svSubmitSiteForm() {
    if (!svSitesState.user) { return; }
    var type = svSiteFormType.value;
    var name = (svSiteFormName.value || '').trim();
    var host = (svSiteFormHost.value || '').trim();
    var portText = (svSiteFormPort.value || '').trim();
    if (!name) { setSvSiteFormMessage('발전소 이름을 입력하세요.', 'error'); svSiteFormName.focus(); return; }
    if (!host) { setSvSiteFormMessage('호스트(DDNS 또는 공인 IP)를 입력하세요.', 'error'); svSiteFormHost.focus(); return; }
    var site = { name: name, type: type, host: host };
    if (portText) {
      if (!/^[0-9]+$/.test(portText) || Number(portText) < 1 || Number(portText) > 65535) {
        setSvSiteFormMessage('포트는 1~65535 사이 숫자여야 합니다.', 'error');
        return;
      }
      site.port = parseInt(portText, 10);
    }
    if (type === 'sma_webbox') {
      var password = svSiteFormPassword.value || '';
      if (password) { site.password = password; }
    } else if (type === 'hyundaiChint') {
      var unitText = (svSiteFormUnitId.value || '').trim();
      if (unitText) {
        if (!/^[0-9]+$/.test(unitText) || Number(unitText) < 1 || Number(unitText) > 247) {
          setSvSiteFormMessage('Unit ID는 1~247 사이 숫자여야 합니다.', 'error');
          return;
        }
        site.unitId = parseInt(unitText, 10);
      }
      site.modbusTransport = svSiteFormTransport.value;
      site.model = (svSiteFormModel.value || '').trim();
    } else if (type === 'rems') {
      var stationText = (svSiteFormStationId.value || '').trim();
      if (stationText) {
        if (!/^[0-9]+$/.test(stationText) || Number(stationText) < 1 || Number(stationText) > 255) {
          setSvSiteFormMessage('국번(Station ID)은 1~255 사이 숫자여야 합니다.', 'error');
          return;
        }
        site.unitId = parseInt(stationText, 10);
      }
    }
    var editingId = svSitesState.editingId;
    svSiteFormSave.disabled = true;
    setSvSiteFormMessage('저장 중...', 'info');
    try {
      var payload = { username: svSitesState.user.username, site: site };
      if (editingId) { payload.siteId = editingId; }
      var data = await adminSolarviewPost('/admin/solarview/sites/save', payload);
      svCloseSiteForm();
      svApplyAdminSites(data);
      setSvSitesMessage((editingId ? '수정했습니다: ' : '추가했습니다: ') + name, 'ok');
    } catch (e) {
      setSvSiteFormMessage(e.message === 'no-password' ? '관리자 비밀번호를 입력하세요.' : ('저장하지 못했습니다: ' + e.message), 'error');
    } finally {
      svSiteFormSave.disabled = false;
    }
  }
  async function svDeleteSite(site) {
    if (!svSitesState.user) { return; }
    var label = site.name || site.id || '발전소';
    if (!window.confirm(label + ' 발전소를 삭제할까요?\\n이 작업은 되돌릴 수 없습니다.')) { return; }
    setSvSitesMessage('삭제 중...', '');
    try {
      var data = await adminSolarviewPost('/admin/solarview/sites/delete', { username: svSitesState.user.username, siteId: site.id });
      if (svSitesState.editingId === site.id) { svCloseSiteForm(); }
      svApplyAdminSites(data);
      setSvSitesMessage('삭제했습니다: ' + label, 'ok');
    } catch (e) {
      setSvSitesMessage(e.message === 'no-password' ? '관리자 비밀번호를 입력하세요.' : ('삭제하지 못했습니다: ' + e.message), 'error');
    }
  }
  svSitesAdd.addEventListener('click', function () { svOpenSiteForm(null); });
  svSiteFormType.addEventListener('change', svUpdateSiteFormFields);
  svSiteFormSave.addEventListener('click', svSubmitSiteForm);
  svSiteFormCancel.addEventListener('click', svCloseSiteForm);
  async function openSolarviewSites(item, force) {
    svSitesState.user = item;
    svSitesState.seq += 1;
    var seq = svSitesState.seq;
    svSitesState.sites = [];
    svSitesState.cards = [];
    svCloseSiteForm();
    svSitesTarget.textContent = '— ' + (item.displayName || '') + ' (' + (item.username || '') + ')';
    svSitesPanel.style.display = 'block';
    clearChildren(svSitesList);
    setSvSitesMessage('발전소 목록을 불러오는 중...', '');
    try {
      var data = await adminSolarviewPost('/admin/solarview/sites', { username: item.username });
      if (seq !== svSitesState.seq) { return; }
      svSitesState.sites = data.sites || [];
      renderSolarviewSites();
      if (!svSitesState.sites.length) {
        setSvSitesMessage('이 회원은 등록한 발전소가 없습니다.', '');
        return;
      }
      setSvSitesMessage('', '');
      await queryAllAdminSites(!!force);
    } catch (e) {
      if (seq !== svSitesState.seq) { return; }
      setSvSitesMessage(e.message === 'no-password' ? '관리자 비밀번호를 입력하세요.' : ('발전소 목록을 불러오지 못했습니다: ' + e.message), 'error');
    }
  }
  svSitesReload.addEventListener('click', function () {
    if (!svSitesState.user) { return; }
    openSolarviewSites(svSitesState.user, true);
  });
  function closeSolarviewSitesPanel() {
    svSitesState.seq += 1;
    svSitesState.user = null;
    svSitesState.sites = [];
    svSitesState.cards = [];
    svCloseSiteForm();
    svSitesPanel.style.display = 'none';
    clearChildren(svSitesList);
    setSvSitesMessage('', '');
  }
  svSitesClose.addEventListener('click', closeSolarviewSitesPanel);
})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# 인버터 모니터링 중계 (KACO WMS · SMA Sunny WebBox · 현대/Chint CPS Modbus · 금비전자/REMS 표준)
#
#  · POST /api/inverter/query   현장 인버터 조회를 대신 실행해 JSON으로 돌려준다.
#      KACO WMS    : http://<host>:<port>/cgi-bin/simpleserver  (SOAP XML)
#                    조회 명령 1(상태) · 100(발전량) · 27(일 상세) · 28(일 합계) · 29(월 합계)만 허용
#      SMA WebBox : http://<host>:<port>/rpc  (JSON-RPC)
#                    GetPlantOverview · GetDevices · GetProcessData만 허용
#      현대 Chint  : <host>:<port>  TCP (rtuOverTcp = SlaveAddr+PDU+CRC16 LE / modbusTcp = MBAP 7바이트+PDU)
#                    HD현대 H125 (HPC-125HL-V2-OU, Shanghai Chint Power Systems) · CPS 403X Modbus
#                    FC04 Read Input Registers(0x0000~0x0045, 70개)만 허용 — 쓰기(FC05/06/15/16) 없음
#  · GET/POST /api/inverter/sites   이용 토큰 ID별 발전소 목록을 서버 데이터 파일에 보관
#
#  SSRF 방어: 호스트를 DNS로 풀어 공인 IP(ipaddress.is_global)인지 확인하고,
#  연결은 그 IP로 직접 한다(리바인딩 방지). 단위 테스트는 INVERTER_ALLOW_PRIVATE_HOSTS=1 로 허용한다.
#  같은 요청은 20초 동안 메모리 캐시한다(force: true 면 캐시를 건너뛴다).
# ---------------------------------------------------------------------------

INVERTER_SITES_PATH = "/api/inverter/sites"
INVERTER_QUERY_PATH = "/api/inverter/query"
INVERTER_POST_PATHS = frozenset({INVERTER_SITES_PATH, INVERTER_QUERY_PATH})

INVERTER_CACHE_TTL_SEC = 20
INVERTER_CACHE_MAX_ENTRIES = 512
INVERTER_TIMEOUT_SEC = 12
MAX_INVERTER_BODY_BYTES = 64 * 1024
MAX_INVERTER_RESPONSE_BYTES = 2 * 1024 * 1024
INVERTER_MAX_SITES = 50
INVERTER_ALLOW_PRIVATE_ENV = "INVERTER_ALLOW_PRIVATE_HOSTS"
INVERTER_DATA_DIR_ENV = "INVERTER_DATA_DIR"
INVERTER_TYPE_KACO = "kaco_wms"
INVERTER_TYPE_SMA = "sma_webbox"
INVERTER_TYPE_CHINT = "hyundaiChint"
INVERTER_TYPE_REMS = "rems"
INVERTER_TYPES = (INVERTER_TYPE_KACO, INVERTER_TYPE_SMA, INVERTER_TYPE_CHINT, INVERTER_TYPE_REMS)
# type 문자열은 대소문자·별칭을 허용하되 저장·응답에는 INVERTER_TYPES 의 정식 표기를 쓴다.
INVERTER_TYPE_ALIASES = {
    "kaco_wms": INVERTER_TYPE_KACO,
    "sma_webbox": INVERTER_TYPE_SMA,
    "hyundaichint": INVERTER_TYPE_CHINT,
    "hyundai_chint": INVERTER_TYPE_CHINT,
    "chint": INVERTER_TYPE_CHINT,
    "cps": INVERTER_TYPE_CHINT,
    "chintmodbus": INVERTER_TYPE_CHINT,
    "chint_modbus": INVERTER_TYPE_CHINT,
    "hdhyundai": INVERTER_TYPE_CHINT,
    "rems": INVERTER_TYPE_REMS,
    "rems_standard": INVERTER_TYPE_REMS,
    "remsstandard": INVERTER_TYPE_REMS,
    "rems_protocol": INVERTER_TYPE_REMS,
    "keumbee": INVERTER_TYPE_REMS,
    "금비전자": INVERTER_TYPE_REMS,
}
KACO_ALLOWED_COMMANDS = frozenset({1, 100, 27, 28, 29})
KACO_STAT_COMMANDS = frozenset({27, 28, 29})
KACO_MAX_GROUP = 6
SMA_ALLOWED_PROCS = frozenset({"GetPlantOverview", "GetDevices", "GetProcessData"})
SMA_PROCESS_DATA_MAX_DEVICES = 5  # 규격상 GetProcessData 한 요청에 최대 5대
SMA_PROCESS_DATA_MAX_TOTAL = 50
# --- HD현대에너지솔루션 H125 (HPC-125HL-V2-OU, Shanghai Chint Power Systems) ---
#  CPS 공식 "100 kW-480 V & 50 kW-208 V Inverter Protocol (CPS 403X)" / Data-Mapping-Three-Phase
#  - 0-based addressing, Big endian(High word first), Function Code 0x04 (Read Input Registers)
#  - RS-485 기본: 9600 bps, 8N1, Unit ID 1 — TCP 변환기·게이트웨이(502 / 8899 / 26 등)를 거쳐 접속
#  - 전송 방식 2가지: rtuOverTcp(SlaveAddr + PDU + CRC16-Modbus LE) / modbusTcp(MBAP 7바이트 + PDU, CRC 없음)
#  - 구현 규격은 kaco_monitor_app/lib/chint_modbus_client.dart 와 100% 동일하게 맞춘다.
CHINT_DEFAULT_PORT = 502
CHINT_DEFAULT_UNIT_ID = 1
CHINT_UNIT_ID_MIN = 1
CHINT_UNIT_ID_MAX = 247
CHINT_MODBUS_TRANSPORTS = ("rtuOverTcp", "modbusTcp")
CHINT_DEFAULT_TRANSPORT = "rtuOverTcp"
CHINT_CONNECT_TIMEOUT_SEC = 5.0
CHINT_RESPONSE_TIMEOUT_SEC = 5.0
CHINT_MAX_FRAME_BYTES = 1024
CHINT_FUNCTION_READ_INPUT_REGISTERS = 0x04
CHINT_BLOCK_START = 0x0000
CHINT_BLOCK_QTY = 0x0046  # 0x0000~0x0045 = 70개
CHINT_SPLIT_FIRST_START = 0x0000
CHINT_SPLIT_FIRST_QTY = 0x0020  # 32개
CHINT_SPLIT_SECOND_START = 0x0020
CHINT_SPLIT_SECOND_QTY = 0x0026  # 38개
CHINT_REG_DEVICE_TYPE = 0x0000
CHINT_REG_SERIAL_START = 0x0006
CHINT_REG_SERIAL_COUNT = 4  # 0x0006~0x0009 (BCD)
CHINT_REG_MODEL_START = 0x000A
CHINT_REG_MODEL_COUNT = 10  # 0x000A~0x0013 (ASCII 20자)
CHINT_REG_TYIELD = 0x0016  # 0x0016~0x0017 (u32, kWh)
CHINT_REG_DYIELD = 0x0018  # u16 ×0.1 kWh
CHINT_REG_PF = 0x001A  # i16 ×0.001
CHINT_REG_PMAX = 0x001B  # u16 ×0.1 kW
CHINT_REG_RUNTIME = 0x001C  # u16 ×0.1 min
CHINT_REG_PAC = 0x001D  # u16 ×0.1 kW
CHINT_REG_SAC = 0x001E  # u16 ×0.1 kVA
CHINT_REG_UAB = 0x001F
CHINT_REG_UBC = 0x0020
CHINT_REG_UCA = 0x0021
CHINT_REG_IA = 0x0022
CHINT_REG_IB = 0x0023
CHINT_REG_IC = 0x0024
CHINT_REG_FREQ = 0x002B  # u16 ×0.1 Hz
CHINT_REG_MODULE_TEMP = 0x002C  # i16 ×0.1 ℃ (방열판)
CHINT_REG_AMBIENT_TEMP = 0x002D  # i16 ×0.1 ℃ (내부)
CHINT_REG_MODE = 0x002F  # u16 비트 플래그
CHINT_REG_QAC = 0x003B  # i16 ×0.1 kVAR
CHINT_REG_PDC = 0x0045  # u16 ×0.1 kW
CHINT_MODE_FAULT = 0x8000
CHINT_MODE_CHECK = 0x4000
CHINT_MODE_STANDBY = 0x2000
CHINT_MODE_RUNNING = 0x1000
CHINT_MODE_DERATE = 0x0800
CHINT_MODE_FLAGS = (
    (CHINT_MODE_FAULT, "Fault"),
    (CHINT_MODE_CHECK, "Check"),
    (CHINT_MODE_STANDBY, "Standby"),
    (CHINT_MODE_RUNNING, "Running"),
    (CHINT_MODE_DERATE, "Derate"),
)
_CHINT_EXCEPTION_NAMES = {
    1: "Illegal Function",
    2: "Illegal Data Address",
    3: "Illegal Data Value",
    4: "Server Device Failure",
    5: "Acknowledge",
    6: "Server Device Busy",
    11: "Gateway Target Failed",
}
# --- 금비전자 / REMS 표준 프로토콜 (한국에너지공단 신재생에너지 통신규격 가이드라인 v1.3) ---
#  요청(5B): 7E | 국번(Station ID) | 01 | CRC16-Modbus(Low) | CRC16-Modbus(High) — 국번 1이면 7E 01 01 D1 88
#  응답(33B): 7E | 국번 | 02 | 00 1A(데이터 26B) | Data | CRC16-Modbus(Low) | CRC16-Modbus(High)
#  Data(26B, Big-endian): PV 전압·전류·출력 / 계통 전압·전류·출력 / 역률(×0.1) / 주파수(×0.1) / 누적 Wh(8B) / 고장 비트(2B)
#  구현 규격은 kaco_monitor_app/lib/rems_protocol_client.dart 와 100% 동일하게 맞춘다.
#  ※ 가이드라인은 태양광 데이터 26B 형식 하나만 정의(단상/삼상 별도 레이아웃 없음). DataLen≠26 이면 추측하지 않고 오류.
REMS_DEFAULT_PORT = 8234  # USR-TCP232-304 공장 기본 원격 포트 기준
REMS_DEFAULT_STATION_ID = 1
REMS_STATION_ID_MIN = 1
REMS_STATION_ID_MAX = 255
REMS_CONNECT_TIMEOUT_SEC = 5.0
REMS_RESPONSE_TIMEOUT_SEC = 5.0
REMS_MAX_FRAME_BYTES = 1024
REMS_SOP = 0x7E
REMS_CMD_REQUEST = 0x01
REMS_CMD_RESPONSE = 0x02
REMS_DATA_LENGTH = 26
REMS_FRAME_LENGTH = 33  # 5 + 26 + 2
REMS_MAX_DATA_LENGTH = 250
REMS_FAULT_EVENT_MASK = 0x1FFE  # 비트 1~12 (비트 0 은 운전 상태: 1=미작동)
REMS_FAULT_BIT_LABELS = {
    0: "인버터 미작동",
    1: "태양전지 과전압",
    2: "태양전지 저전압",
    3: "태양전지 과전류",
    4: "인버터 IGBT 에러",
    5: "인버터 과온",
    6: "계통 과전압",
    7: "계통 저전압",
    8: "계통 과전류",
    9: "계통 과주파수",
    10: "계통 저주파수",
    11: "단독운전(정전)",
    12: "지락(누전)",
}
PRIVATE_HOST_MESSAGE = "클라우드 서버에서는 내부망 IP에 접속할 수 없습니다. DDNS 또는 공인 IP를 입력해 주세요."

KACO_DIO_BITS = {
    4: "SP3",
    5: "EmergencyStop",
    6: "SP2",
    7: "SP1",
    8: "IOSMeterRed",
    9: "IOSMeterYellow",
    11: "F10",
    12: "TH3",
    13: "TH1",
    20: "CB20",
    22: "MC21",
    23: "CB10",
    27: "PVArray",
    28: "Grid",
    31: "Inverter",
}

KACO_STATUS_INT_TAGS = (
    "iPVPower", "iPVVoltage", "iPVCurrent", "iPVTemperature", "iPVIradiation",
    "iWindSpeed", "iPT1000Temp", "iPebbTemp2", "iPebbTemp3", "iInverterTemp",
    "iCabinetTemp", "iHumidity", "iInvVoltR", "iInvVoltS", "iInvVoltT",
    "iDCLinkVolt", "iDIOStatus", "iGridPower", "iGridVoltageR", "iGridVoltageS",
    "iGridVoltageT", "iGridCurrentR", "iGridCurrentS", "iGridCurrentT",
    "iGridFreq", "iInvCurrentR", "iInvCurrentS", "iInvCurrentT", "iInvFreq",
)

_INVERTER_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?$")
_SITE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
_SITE_READONLY_KEYS = (
    "id", "name", "type", "host", "port", "password",
    "model", "unitId", "modbusTransport",
)


class InverterRelayError(Exception):
    """인버터 중계 API에서 클라이언트에 돌려 줄 오류."""

    def __init__(self, code, message, status=400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def inverter_allow_private_hosts():
    return str(os.environ.get(INVERTER_ALLOW_PRIVATE_ENV, "")).strip().lower() in ("1", "true", "yes", "on")


def get_inverter_data_dir():
    raw = str(os.environ.get(INVERTER_DATA_DIR_ENV, "")).strip()
    if raw:
        path = os.path.expanduser(raw)
        if not os.path.isabs(path):
            path = os.path.join(os.getcwd(), path)
        return path
    return os.path.join(SERVER_DIR, "data")


def get_inverter_sites_file():
    return os.path.join(get_inverter_data_dir(), "inverter_sites.json")


def is_blocked_ip(ip_text):
    """사설·루프백·링크로컬·CGNAT·미지정·멀티캐스트 등 공인 IP가 아니면 True."""
    try:
        addr = ipaddress.ip_address(str(ip_text).strip())
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return not addr.is_global


def clean_inverter_host(value):
    text = str(value or "").strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if text.endswith("."):
        text = text.rstrip(".")
    if not text or len(text) > 253:
        raise InverterRelayError("INVALID_HOST", "호스트 주소를 입력해 주세요.", 400)
    if "://" in text or "/" in text or "@" in text or any(ch.isspace() for ch in text):
        raise InverterRelayError(
            "INVALID_HOST",
            "호스트에는 주소만 입력해 주세요. (예: myplant.iptime.org — http:// 나 경로는 빼고 입력)",
            400,
        )
    if ":" in text:
        try:
            ipaddress.IPv6Address(text)
        except ValueError:
            raise InverterRelayError("INVALID_HOST", "호스트 형식이 올바르지 않습니다.", 400)
    elif not _INVERTER_HOST_RE.match(text):
        raise InverterRelayError("INVALID_HOST", "호스트 형식이 올바르지 않습니다.", 400)
    return text


def clean_inverter_port(value, default):
    if value is None or str(value).strip() == "":
        return default
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        raise InverterRelayError("INVALID_PORT", "포트는 1~65535 사이 숫자여야 합니다.", 400)
    if port < 1 or port > 65535:
        raise InverterRelayError("INVALID_PORT", "포트는 1~65535 사이 숫자여야 합니다.", 400)
    return port


def resolve_inverter_target(host, port):
    """SSRF 방어: 호스트를 검증하고 접속에 쓸 IP 목록을 돌려준다.

    반환값은 (정리된 호스트, [IP...]). 공인 IP가 아니면 InverterRelayError(BLOCKED_HOST).
    INVERTER_ALLOW_PRIVATE_HOSTS=1 이면 사설·내부망 IP도 허용한다(단위 테스트 전용).
    """
    clean_host = clean_inverter_host(host)
    allow_private = inverter_allow_private_hosts()
    literal = None
    try:
        literal = ipaddress.ip_address(clean_host)
    except ValueError:
        literal = None
    if literal is not None:
        if not allow_private and is_blocked_ip(literal):
            raise InverterRelayError("BLOCKED_HOST", PRIVATE_HOST_MESSAGE, 400)
        return clean_host, [str(literal)]
    if not allow_private and (clean_host == "localhost" or clean_host.endswith(".localhost")):
        raise InverterRelayError("BLOCKED_HOST", PRIVATE_HOST_MESSAGE, 400)
    try:
        infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise InverterRelayError("HOST_NOT_FOUND", "호스트 주소를 찾을 수 없습니다: %s" % clean_host, 400)
    addrs = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in addrs:
            addrs.append(addr)
    if not addrs:
        raise InverterRelayError("HOST_NOT_FOUND", "호스트 주소를 찾을 수 없습니다: %s" % clean_host, 400)
    if not allow_private:
        for addr in addrs:
            if is_blocked_ip(addr):
                raise InverterRelayError("BLOCKED_HOST", PRIVATE_HOST_MESSAGE, 400)
    return clean_host, addrs


def _inverter_host_header(host, port):
    host_part = "[%s]" % host if ":" in host else host
    return host_part if port == 80 else "%s:%d" % (host_part, port)


def inverter_http_post(host, port, addrs, path, body_bytes, content_type, timeout=INVERTER_TIMEOUT_SEC):
    """검증된 IP로 직접 HTTP POST 한다(리다이렉트를 따라가지 않는다)."""
    last_error = None
    for addr in addrs:
        conn = None
        try:
            conn = HTTPConnection(addr, port, timeout=timeout)
            conn.request(
                "POST",
                path,
                body=body_bytes,
                headers={
                    "Host": _inverter_host_header(host, port),
                    "Content-Type": content_type,
                    "Content-Length": str(len(body_bytes)),
                    "Accept": "*/*",
                    "Connection": "close",
                    "User-Agent": "vworld-proxy-inverter/1.0",
                },
            )
            response = conn.getresponse()
            data = response.read(MAX_INVERTER_RESPONSE_BYTES + 1)
            if len(data) > MAX_INVERTER_RESPONSE_BYTES:
                raise InverterRelayError("RESPONSE_TOO_LARGE", "인버터 응답이 너무 큽니다.", 502)
            return response.status, (response.getheader("Content-Type") or ""), data
        except InverterRelayError:
            raise
        except (OSError, HTTPException, ValueError) as exc:
            last_error = exc
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass
    if last_error is not None:
        raise InverterRelayError(
            "UPSTREAM_UNREACHABLE",
            "인버터에 연결하지 못했습니다. 호스트·포트와 현장 인터넷 연결을 확인해 주세요.",
            502,
        )
    raise InverterRelayError("UPSTREAM_UNREACHABLE", "인버터에 연결하지 못했습니다.", 502)


# --- KACO WMS SOAP ---------------------------------------------------------

def kaco_build_envelope(base_url, code, args=None):
    parts = [
        "<soap:Envelope xmlns:xsi='http://www.w3.org/2001/XMLSchema-instance' "
        "xmlns:xsd='http://www.w3.org/2001/XMLSchema' "
        "xmlns:soap='http://schemas.xmlsoap.org/soap/envelope/'>",
        "<soap:Body><talkToDsp xmlns:m='%s'>" % xml_escape(base_url, {"'": "&apos;"}),
        "<aci_request_code type='int'>%d</aci_request_code>" % code,
    ]
    for idx, val in enumerate(list(args or [])[:4], start=1):
        if val is None:
            continue
        if isinstance(val, str):
            parts.append(
                "<aci_request_arg%d type='string'>%s</aci_request_arg%d>"
                % (idx, xml_escape(val), idx)
            )
        else:
            parts.append("<aci_request_arg%d type='int'>%d</aci_request_arg%d>" % (idx, int(val), idx))
    parts.append("</talkToDsp></soap:Body></soap:Envelope>")
    return "".join(parts)


def _xml_local_name(tag):
    return str(tag).rsplit("}", 1)[-1]


def _xml_node_text(root, name):
    for el in root.iter():
        if _xml_local_name(el.tag) == name:
            return (el.text or "").strip()
    return None


def _xml_int(text, default=0):
    try:
        return int(str(text).strip())
    except (TypeError, ValueError):
        return default


def kaco_request(base_url, host, port, addrs, code, args=None, timeout=INVERTER_TIMEOUT_SEC):
    body = kaco_build_envelope(base_url, code, args).encode("utf-8")
    status, _ctype, data = inverter_http_post(
        host, port, addrs, "/cgi-bin/simpleserver", body, "text/xml; charset=utf-8", timeout
    )
    if status != 200:
        raise InverterRelayError("INVERTER_HTTP_ERROR", "인버터가 HTTP %d 응답을 보냈습니다." % status, 502)
    text = data.decode("utf-8", "replace")
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise InverterRelayError("INVALID_RESPONSE", "인버터 응답을 XML로 해석할 수 없습니다.", 502)
    rc_text = _xml_node_text(root, "aci_response_code")
    if rc_text is None:
        raise InverterRelayError("INVALID_RESPONSE", "인버터 SOAP 응답에 응답코드(aci_response_code)가 없습니다.", 502)
    try:
        rc = int(rc_text)
    except ValueError:
        raise InverterRelayError("INVALID_RESPONSE", "인버터 응답코드가 숫자가 아닙니다.", 502)
    return rc, root


def decode_kaco_faults(hex_str):
    """szFaultData(16진수 32글자=128bit) → 고장 코드 목록 (wms.jar StatusResponse 기준)."""
    text = str(hex_str or "").strip()
    if len(text) < 32:
        return []
    out = []
    for i in range(32):
        try:
            val = int(text[i], 16)
        except ValueError:
            continue
        for bit in range(4):
            if (val >> bit) & 1:
                fid = i * 4 + bit
                if 0 <= fid <= 63:
                    out.append(fid + 1)
                elif 64 <= fid <= 127:
                    out.append(fid + 16)
    return out


def kaco_fault_level(fault_ids):
    if not fault_ids:
        return 0
    return 2 if any(fid <= 64 for fid in fault_ids) else 1


def parse_kaco_status(root):
    def f10(name):
        return _xml_int(_xml_node_text(root, name)) / 10.0

    raw = {n: _xml_int(_xml_node_text(root, n)) for n in KACO_STATUS_INT_TAGS}
    dio = raw["iDIOStatus"]
    fault_hex = _xml_node_text(root, "szFaultData") or ""
    faults = decode_kaco_faults(fault_hex)
    return {
        "product_info": _xml_node_text(root, "szProductInfo"),
        "pv_power_kw": raw["iPVPower"] / 10.0,
        "pv_voltage_v": raw["iPVVoltage"] / 10.0,
        "pv_current_a": raw["iPVCurrent"] / 10.0,
        "pv_temp_c": raw["iPVTemperature"] / 10.0,
        "pv_irradiation_wm2": raw["iPVIradiation"] / 10.0,
        "wind_speed": raw["iWindSpeed"] / 10.0,
        "ambient_temp_c": raw["iPT1000Temp"] / 10.0,
        "pebb_temp2_c": raw["iPebbTemp2"] / 10.0,
        "pebb_temp3_c": raw["iPebbTemp3"] / 10.0,
        "inv_temp_c": raw["iInverterTemp"] / 10.0,
        "cabinet_temp_c": raw["iCabinetTemp"] / 10.0,
        "humidity_pct": raw["iHumidity"] / 10.0,
        "inv_volt_r": raw["iInvVoltR"] / 10.0,
        "inv_volt_s": raw["iInvVoltS"] / 10.0,
        "inv_volt_t": raw["iInvVoltT"] / 10.0,
        "inv_current_r": raw["iInvCurrentR"] / 10.0,
        "inv_current_s": raw["iInvCurrentS"] / 10.0,
        "inv_current_t": raw["iInvCurrentT"] / 10.0,
        "inv_freq_hz": raw["iInvFreq"] / 10.0,
        "dc_link_volt": raw["iDCLinkVolt"] / 10.0,
        "grid_power_kw": raw["iGridPower"] / 10.0,
        "grid_volt_r": raw["iGridVoltageR"] / 10.0,
        "grid_volt_s": raw["iGridVoltageS"] / 10.0,
        "grid_volt_t": raw["iGridVoltageT"] / 10.0,
        "grid_current_r": raw["iGridCurrentR"] / 10.0,
        "grid_current_s": raw["iGridCurrentS"] / 10.0,
        "grid_current_t": raw["iGridCurrentT"] / 10.0,
        "grid_freq_hz": raw["iGridFreq"] / 10.0,
        "dio_status": dio,
        "dio_bits": {name: (dio >> bit) & 1 for bit, name in KACO_DIO_BITS.items()},
        "fault_data_hex": fault_hex,
        "fault_ids": faults,
        "fault_level": kaco_fault_level(faults),
    }


def parse_kaco_day_points(root):
    """command 27 szStatisticsData: 'HHMMvalue,HHMMvalue,...' → [{hour, minute, value}] (값 ÷10)."""
    raw = _xml_node_text(root, "szStatisticsData") or ""
    if not raw.strip():
        return []
    out = []
    for part in raw.split(","):
        token = part.strip()
        if len(token) <= 4:
            continue
        try:
            hour = int(token[0:2])
            minute = int(token[2:4])
            value = float(token[4:]) / 10.0
        except ValueError:
            continue
        if hour < 0 or hour > 23 or minute < 0 or minute > 59:
            continue
        out.append({"hour": hour, "minute": minute, "value": value})
    out.sort(key=lambda p: p["hour"] * 60 + p["minute"])
    return out


# --- SMA Sunny WebBox JSON-RPC ----------------------------------------------

def _try_sma_json_map(text):
    s = str(text or "")
    if s.startswith("\ufeff"):
        s = s[1:]
    s = s.strip()
    if len(s) >= 4 and s[:4].upper() == "RPC=":
        s = s[4:].strip()
    if not s.startswith("{"):
        return None
    try:
        parsed = json.loads(s)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def sma_build_request(proc, password_md5="", params=None):
    req = {"version": "1.0", "proc": proc, "id": "1", "format": "JSON"}
    if password_md5:
        req["passwd"] = password_md5
    if params is not None:
        req["params"] = params
    return json.dumps(req, ensure_ascii=False, separators=(",", ":"))


def sma_call(host, port, addrs, proc, password_md5="", params=None, timeout=INVERTER_TIMEOUT_SEC):
    """raw JSON POST → 응답이 JSON이 아니거나 4xx/5xx면 RPC=<json> form 으로 1회 재시도."""
    json_body = sma_build_request(proc, password_md5, params)
    attempts = (
        ("application/json; charset=utf-8", json_body.encode("utf-8")),
        (
            "application/x-www-form-urlencoded; charset=utf-8",
            ("RPC=" + quote_plus(json_body)).encode("utf-8"),
        ),
    )
    status = 0
    text = ""
    parsed = None
    for idx, (ctype, body) in enumerate(attempts):
        status, _resp_ctype, data = inverter_http_post(host, port, addrs, "/rpc", body, ctype, timeout)
        text = data.decode("utf-8", "replace")
        parsed = _try_sma_json_map(text)
        if idx == 0 and (parsed is None or status >= 400):
            continue
        break
    if status != 200:
        raise InverterRelayError("INVERTER_HTTP_ERROR", "인버터가 HTTP %d 응답을 보냈습니다." % status, 502)
    if parsed is None:
        preview = text.strip()[:160]
        raise InverterRelayError(
            "INVALID_RESPONSE",
            "SMA Sunny WebBox 응답을 JSON으로 해석할 수 없습니다. " + ("(%s)" % preview if preview else "(빈 응답)"),
            502,
        )
    if parsed.get("error") is not None:
        err = parsed.get("error")
        if isinstance(err, dict):
            message = str(err.get("message") or err.get("error") or err)
        else:
            message = str(err)
        raise InverterRelayError("SMA_RPC_ERROR", "SMA WebBox 오류: %s" % message, 502)
    result = parsed.get("result")
    if not isinstance(result, dict):
        raise InverterRelayError("INVALID_RESPONSE", "%s 응답에 result가 없습니다." % proc, 502)
    return result


def _as_int(value, label, code="INVALID_ARGS"):
    if isinstance(value, bool):
        raise InverterRelayError(code, "%s 값이 올바르지 않습니다." % label, 400)
    if isinstance(value, int):
        return value
    text = str(value if value is not None else "").strip()
    if not re.fullmatch(r"-?\d{1,10}", text):
        raise InverterRelayError(code, "%s 값이 올바르지 않습니다." % label, 400)
    return int(text)


def sanitize_sma_process_params(raw_params):
    if not isinstance(raw_params, dict):
        raise InverterRelayError("INVALID_PARAMS", "GetProcessData에는 params.devices 목록이 필요합니다.", 400)
    devices = raw_params.get("devices")
    if not isinstance(devices, list) or not devices:
        raise InverterRelayError("INVALID_PARAMS", "GetProcessData에는 params.devices 목록이 필요합니다.", 400)
    if len(devices) > SMA_PROCESS_DATA_MAX_TOTAL:
        raise InverterRelayError("INVALID_PARAMS", "한 번에 최대 %d대까지 조회할 수 있습니다." % SMA_PROCESS_DATA_MAX_TOTAL, 400)
    cleaned = []
    for item in devices:
        if not isinstance(item, dict):
            raise InverterRelayError("INVALID_PARAMS", "devices 항목이 올바르지 않습니다.", 400)
        key_raw = item.get("key")
        if not isinstance(key_raw, str):
            raise InverterRelayError("INVALID_PARAMS", "장치 key가 올바르지 않습니다.", 400)
        key = key_raw.strip()
        if not key or len(key) > 128:
            raise InverterRelayError("INVALID_PARAMS", "장치 key가 올바르지 않습니다.", 400)
        channels = item.get("channels")
        if channels is not None:
            if not isinstance(channels, list) or len(channels) > 64:
                raise InverterRelayError("INVALID_PARAMS", "channels 목록이 올바르지 않습니다.", 400)
            clean_channels = []
            for ch in channels:
                if not isinstance(ch, str):
                    raise InverterRelayError("INVALID_PARAMS", "channels 항목이 올바르지 않습니다.", 400)
                name = ch.strip()
                if not name or len(name) > 64:
                    raise InverterRelayError("INVALID_PARAMS", "channels 항목이 올바르지 않습니다.", 400)
                clean_channels.append(name)
            channels = clean_channels
        cleaned.append({"key": key, "channels": channels})
    return {"devices": cleaned}


def sma_process_data(host, port, addrs, password_md5, params):
    """규격상 최대 5대씩 나눠 GetProcessData를 호출하고 devices 목록을 합친다."""
    devices = params.get("devices") or []
    merged = []
    for start in range(0, len(devices), SMA_PROCESS_DATA_MAX_DEVICES):
        chunk = devices[start:start + SMA_PROCESS_DATA_MAX_DEVICES]
        result = sma_call(host, port, addrs, "GetProcessData", password_md5, {"devices": chunk})
        items = result.get("devices")
        if isinstance(items, list):
            merged.extend(items)
    return {"devices": merged}


# --- HD현대 Chint / CPS 403X Modbus (FC04 Read Input Registers) ---------------
#  kaco_monitor_app/lib/chint_modbus_client.dart 의 프레임 형식·검증·해석 규칙을
#  Python 표준 라이브러리(socket)로 그대로 옮긴 읽기 전용 구현. 쓰기 기능은 없다.


def normalize_inverter_type(raw):
    """type 문자열(대소문자·별칭 허용) → 정식 표기. 알 수 없으면 빈 문자열."""
    key = str(raw or "").strip().lower()
    return INVERTER_TYPE_ALIASES.get(key, "")


def inverter_default_port(itype):
    if itype == INVERTER_TYPE_KACO:
        return 81
    if itype == INVERTER_TYPE_SMA:
        return 80
    if itype == INVERTER_TYPE_REMS:
        return REMS_DEFAULT_PORT
    return CHINT_DEFAULT_PORT


def chint_modbus_exception_name(code):
    return _CHINT_EXCEPTION_NAMES.get(code, "Unknown")


def chint_crc16_modbus(data):
    """CRC16-Modbus (다항식 0xA001 반사, 초기값 0xFFFF). 반환값은 16비트 정수."""
    crc = 0xFFFF
    for byte in data:
        crc ^= int(byte) & 0xFF
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def chint_append_crc16(pdu):
    """PDU 끝에 CRC16-Modbus 를 Low byte → High byte 순서(LE)로 붙인다."""
    crc = chint_crc16_modbus(pdu)
    return list(pdu) + [crc & 0xFF, (crc >> 8) & 0xFF]


def chint_verify_crc16(frame):
    """프레임 끝 2바이트(LE)의 CRC16-Modbus 가 앞부분과 맞는지 확인한다."""
    if len(frame) < 4:
        return False
    body = frame[:-2]
    got = ((frame[-1] & 0xFF) << 8) | (frame[-2] & 0xFF)
    return got == chint_crc16_modbus(body)


def build_chint_rtu_request(unit_id, start, qty, function_code=CHINT_FUNCTION_READ_INPUT_REGISTERS):
    """RTU over TCP 요청 프레임: SlaveAddr + FC + Start(2) + Qty(2) + CRC16(LE)."""
    pdu = [
        unit_id & 0xFF,
        function_code & 0xFF,
        (start >> 8) & 0xFF,
        start & 0xFF,
        (qty >> 8) & 0xFF,
        qty & 0xFF,
    ]
    return chint_append_crc16(pdu)


def build_chint_modbus_tcp_request(transaction_id, unit_id, start, qty, function_code=CHINT_FUNCTION_READ_INPUT_REGISTERS):
    """Modbus TCP 요청 프레임: MBAP 7바이트(트랜잭션 ID 2 + 프로토콜 ID 2 + 길이 2 + Unit ID 1) + PDU."""
    return [
        (transaction_id >> 8) & 0xFF,
        transaction_id & 0xFF,
        0x00,
        0x00,
        0x00,
        0x06,
        unit_id & 0xFF,
        function_code & 0xFF,
        (start >> 8) & 0xFF,
        start & 0xFF,
        (qty >> 8) & 0xFF,
        qty & 0xFF,
    ]


def format_hex_bytes(data):
    return " ".join("%02X" % (int(b) & 0xFF) for b in data)


class ChintModbusError(Exception):
    """Chint/CPS Modbus 프레임·전송 오류. exception_code 가 있으면 모드버스 예외 응답."""

    def __init__(self, message, exception_code=None, is_timeout=False):
        super().__init__(message)
        self.message = message
        self.exception_code = exception_code
        self.is_timeout = is_timeout


def parse_chint_rtu_response(
    frame,
    expected_unit_id,
    expected_function_code=CHINT_FUNCTION_READ_INPUT_REGISTERS,
    expected_qty=None,
):
    """RTU over TCP 응답 프레임 → 레지스터 목록(16비트 Big endian)."""
    if len(frame) < 5:
        raise ChintModbusError("잘못된 응답: 프레임이 너무 짧음 (%d바이트)" % len(frame))
    if not chint_verify_crc16(frame):
        raise ChintModbusError("CRC16 불일치 (응답 손상 또는 프레임 형식 오류)")
    unit = frame[0] & 0xFF
    if unit != expected_unit_id:
        raise ChintModbusError("Unit ID 불일치 (응답 %d, 기대 %d)" % (unit, expected_unit_id))
    fc = frame[1] & 0xFF
    if fc & 0x80:
        code = frame[2] & 0xFF
        raise ChintModbusError(
            "Modbus 예외 응답: 기능 0x%X · 코드 %d (%s)" % (fc & 0x7F, code, chint_modbus_exception_name(code)),
            exception_code=code,
        )
    if fc != expected_function_code:
        raise ChintModbusError(
            "예상치 않은 기능 코드 0x%X (기대 0x%X)" % (fc, expected_function_code)
        )
    byte_count = frame[2] & 0xFF
    if byte_count % 2 == 1:
        raise ChintModbusError("바이트 수가 홀수입니다 (%d)" % byte_count)
    if len(frame) != 3 + byte_count + 2:
        raise ChintModbusError(
            "프레임 길이 불일치: 바이트 수 %d → 기대 %d바이트, 실제 %d바이트"
            % (byte_count, 3 + byte_count + 2, len(frame))
        )
    regs = []
    for i in range(byte_count // 2):
        hi = 3 + i * 2
        regs.append(((frame[hi] & 0xFF) << 8) | (frame[hi + 1] & 0xFF))
    if expected_qty is not None and len(regs) != expected_qty:
        raise ChintModbusError("레지스터 개수 불일치 (응답 %d개, 기대 %d개)" % (len(regs), expected_qty))
    return regs


def parse_chint_modbus_tcp_response(
    frame,
    expected_transaction_id,
    expected_unit_id,
    expected_function_code=CHINT_FUNCTION_READ_INPUT_REGISTERS,
    expected_qty=None,
):
    """Modbus TCP 응답 프레임(MBAP + PDU) → 레지스터 목록."""
    if len(frame) < 6:
        raise ChintModbusError("잘못된 응답: 프레임이 너무 짧음 (%d바이트)" % len(frame))
    tx_id = ((frame[0] & 0xFF) << 8) | (frame[1] & 0xFF)
    proto = ((frame[2] & 0xFF) << 8) | (frame[3] & 0xFF)
    length = ((frame[4] & 0xFF) << 8) | (frame[5] & 0xFF)
    if proto != 0:
        raise ChintModbusError("MBAP 프로토콜 ID가 Modbus(0)이 아닙니다 (0x%X)" % proto)
    if tx_id != expected_transaction_id:
        raise ChintModbusError("트랜잭션 ID 불일치 (응답 %d, 기대 %d)" % (tx_id, expected_transaction_id))
    if length < 3:
        raise ChintModbusError("MBAP 길이 필드가 너무 작습니다 (%d)" % length)
    if len(frame) != 6 + length:
        raise ChintModbusError(
            "프레임 길이 불일치: MBAP 길이 %d → 기대 %d바이트, 실제 %d바이트"
            % (length, 6 + length, len(frame))
        )
    unit = frame[6] & 0xFF
    if unit != expected_unit_id:
        raise ChintModbusError("Unit ID 불일치 (응답 %d, 기대 %d)" % (unit, expected_unit_id))
    fc = frame[7] & 0xFF
    if fc & 0x80:
        code = frame[8] & 0xFF
        raise ChintModbusError(
            "Modbus 예외 응답: 기능 0x%X · 코드 %d (%s)" % (fc & 0x7F, code, chint_modbus_exception_name(code)),
            exception_code=code,
        )
    if fc != expected_function_code:
        raise ChintModbusError(
            "예상치 않은 기능 코드 0x%X (기대 0x%X)" % (fc, expected_function_code)
        )
    byte_count = frame[8] & 0xFF
    if byte_count % 2 == 1:
        raise ChintModbusError("바이트 수가 홀수입니다 (%d)" % byte_count)
    if length != 3 + byte_count:
        raise ChintModbusError(
            "MBAP 길이 불일치: 길이 %d, 바이트 수 %d (기대 %d)" % (length, byte_count, 3 + byte_count)
        )
    regs = []
    for i in range(byte_count // 2):
        hi = 9 + i * 2
        regs.append(((frame[hi] & 0xFF) << 8) | (frame[hi + 1] & 0xFF))
    if expected_qty is not None and len(regs) != expected_qty:
        raise ChintModbusError("레지스터 개수 불일치 (응답 %d개, 기대 %d개)" % (len(regs), expected_qty))
    return regs


def _chint_u16(regs, addr):
    return regs[addr] & 0xFFFF


def _chint_s16(regs, addr):
    v = regs[addr] & 0xFFFF
    return v - 0x10000 if v >= 0x8000 else v


def decode_chint_serial_bcd(regs):
    """0x0006~0x0009 (4 regs = 16 BCD nibble) → 시리얼 번호 문자열."""
    digits = []
    all_bcd = True
    for i in range(CHINT_REG_SERIAL_COUNT):
        r = _chint_u16(regs, CHINT_REG_SERIAL_START + i)
        for shift in (12, 8, 4, 0):
            d = (r >> shift) & 0xF
            if d > 9:
                all_bcd = False
            digits.append("%X" % d)
    text = "".join(digits)
    if not all_bcd:
        return text
    stripped = text.lstrip("0")
    return stripped if stripped else "0"


def decode_chint_ascii(regs, start, count):
    """ASCII 문자열 레지스터(1 reg = 2 chars, Big endian) → 문자열 (앞뒤 NUL·공백 제거)."""
    raw = bytearray()
    for i in range(count):
        r = _chint_u16(regs, start + i)
        raw.append((r >> 8) & 0xFF)
        raw.append(r & 0xFF)
    begin = 0
    end = len(raw)
    while begin < end and raw[begin] in (0x00, 0x20):
        begin += 1
    while end > begin and raw[end - 1] in (0x00, 0x20):
        end -= 1
    return bytes(raw[begin:end]).decode("latin-1").strip()


def chint_mode_label(raw):
    """Mode (0x002F) 비트 플래그 → 사람이 읽는 이름 (Dart chintModeLabel 과 동일)."""
    m = raw & 0xFFFF
    if m & CHINT_MODE_FAULT:
        return "고장 (Fault)"
    if m & CHINT_MODE_CHECK:
        return "점검 (Check)"
    if m & CHINT_MODE_RUNNING:
        if m & CHINT_MODE_DERATE:
            return "운전 중 · 감발 (Running/Derate)"
        return "운전 중 (Running)"
    if m & CHINT_MODE_DERATE:
        return "감발 운전 (Derate)"
    if m & CHINT_MODE_STANDBY:
        return "대기 (Standby)"
    return "상태 없음 (0x%04X)" % m


def chint_mode_labels(raw):
    """켜져 있는 Mode 비트 이름 목록 (Fault·Check·Standby·Running·Derate)."""
    m = raw & 0xFFFF
    return [name for bit, name in CHINT_MODE_FLAGS if m & bit]


def parse_chint_status(registers):
    """0x0000~0x0045 (70개) 레지스터 → CPS 403X 실시간 값 dict (÷10·÷1000 등 환산)."""
    if len(registers) < CHINT_BLOCK_QTY:
        raise ChintModbusError(
            "레지스터 블록이 짧습니다 (%d개, 기대 %d개)" % (len(registers), CHINT_BLOCK_QTY)
        )
    regs = [int(v) & 0xFFFF for v in registers[:CHINT_BLOCK_QTY]]
    total_kwh = float(
        (_chint_u16(regs, CHINT_REG_TYIELD) << 16) | _chint_u16(regs, CHINT_REG_TYIELD + 1)
    )
    pac_kw = _chint_u16(regs, CHINT_REG_PAC) / 10.0
    pdc_kw = _chint_u16(regs, CHINT_REG_PDC) / 10.0
    eff_pct = None if pdc_kw <= 0.001 else pac_kw / pdc_kw * 100.0
    mode = _chint_u16(regs, CHINT_REG_MODE)
    return {
        "pacKw": pac_kw,
        "pdcKw": pdc_kw,
        "dailyKwh": _chint_u16(regs, CHINT_REG_DYIELD) / 10.0,
        "totalKwh": total_kwh,
        "pf": _chint_s16(regs, CHINT_REG_PF) / 1000.0,
        "freqHz": _chint_u16(regs, CHINT_REG_FREQ) / 10.0,
        "sacKva": _chint_u16(regs, CHINT_REG_SAC) / 10.0,
        "qacKvar": _chint_s16(regs, CHINT_REG_QAC) / 10.0,
        "pmaxKw": _chint_u16(regs, CHINT_REG_PMAX) / 10.0,
        "runMin": _chint_u16(regs, CHINT_REG_RUNTIME) / 10.0,
        "effPct": eff_pct,
        "uab": _chint_u16(regs, CHINT_REG_UAB) / 10.0,
        "ubc": _chint_u16(regs, CHINT_REG_UBC) / 10.0,
        "uca": _chint_u16(regs, CHINT_REG_UCA) / 10.0,
        "ia": _chint_s16(regs, CHINT_REG_IA) / 10.0,
        "ib": _chint_s16(regs, CHINT_REG_IB) / 10.0,
        "ic": _chint_s16(regs, CHINT_REG_IC) / 10.0,
        "moduleTemp": _chint_s16(regs, CHINT_REG_MODULE_TEMP) / 10.0,
        "ambientTemp": _chint_s16(regs, CHINT_REG_AMBIENT_TEMP) / 10.0,
        "mode": mode,
        "modeHex": "0x%04X" % mode,
        "modeLabel": chint_mode_label(mode),
        "modeLabels": chint_mode_labels(mode),
        "deviceType": _chint_u16(regs, CHINT_REG_DEVICE_TYPE),
        "serialNumber": decode_chint_serial_bcd(regs),
        "model": decode_chint_ascii(regs, CHINT_REG_MODEL_START, CHINT_REG_MODEL_COUNT),
    }


def _chint_transport_label(transport):
    return "Modbus TCP" if transport == "modbusTcp" else "RTU over TCP"


def _chint_timeout_message():
    return "응답 시간 초과 (%dms 동안 응답 없음)" % int(round(CHINT_RESPONSE_TIMEOUT_SEC * 1000))


def _chint_recv_more(sock, buf, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ChintModbusError(_chint_timeout_message(), is_timeout=True)
    sock.settimeout(remaining)
    try:
        chunk = sock.recv(4096)
    except socket.timeout:
        raise ChintModbusError(_chint_timeout_message(), is_timeout=True)
    except OSError as exc:
        raise ChintModbusError("소켓 오류: %s" % exc)
    if not chunk:
        raise ChintModbusError("연결이 닫혔습니다 (상대방이 연결을 끊음)")
    buf.extend(chunk)
    if len(buf) > CHINT_MAX_FRAME_BYTES:
        raise ChintModbusError("응답이 너무 큽니다 (%d바이트 초과)" % CHINT_MAX_FRAME_BYTES)


def _chint_extract_frame(transport, buf):
    """buf 앞부분에서 응답 프레임 1개를 꺼낸다. 아직 덜 왔으면 None."""
    if transport == "modbusTcp":
        if len(buf) < 6:
            return None
        length = ((buf[4] & 0xFF) << 8) | (buf[5] & 0xFF)
        if length < 2 or length > 254:
            # 비정상 MBAP 길이 → 버퍼 전체를 돌려 파서가 오류를 설명하게 한다
            frame = bytes(buf)
            del buf[:]
            return frame
        if len(buf) < 6 + length:
            return None
        frame = bytes(buf[:6 + length])
        del buf[:6 + length]
        return frame
    # RTU over TCP
    if len(buf) < 2:
        return None
    fc = buf[1] & 0xFF
    if fc & 0x80:
        total = 5  # Unit + FC(+0x80) + ExceptionCode + CRC(2)
    else:
        if len(buf) < 3:
            return None
        byte_count = buf[2] & 0xFF
        total = 3 + byte_count + 2
        if total > 260:
            frame = bytes(buf)
            del buf[:]
            return frame
    if len(buf) < total:
        return None
    frame = bytes(buf[:total])
    del buf[:total]
    return frame


def chint_read_input_registers(sock, buf, transport, unit_id, start, qty, tx_state, logs):
    """FC04 Read Input Registers 1회 요청/응답. 요청·응답 HEX 를 logs 에 남긴다."""
    if unit_id < CHINT_UNIT_ID_MIN or unit_id > CHINT_UNIT_ID_MAX:
        raise ChintModbusError("Unit ID는 1~247 사이여야 합니다 (현재 %d)" % unit_id)
    if qty < 1 or qty > 125:
        raise ChintModbusError("한 번에 읽을 수 있는 레지스터는 1~125개입니다 (요청 %d개)" % qty)
    if start < 0 or start + qty > 0x10000:
        raise ChintModbusError("레지스터 주소 범위를 벗어났습니다 (start=%d, qty=%d)" % (start, qty))

    tx_id = 0
    if transport == "modbusTcp":
        tx_state["tx_id"] = (tx_state["tx_id"] + 1) & 0xFFFF
        if tx_state["tx_id"] == 0:
            tx_state["tx_id"] = 1
        tx_id = tx_state["tx_id"]
        request = build_chint_modbus_tcp_request(tx_id, unit_id, start, qty)
    else:
        request = build_chint_rtu_request(unit_id, start, qty)

    label = "FC04 0x%04X ×%d (%s)" % (start, qty, _chint_transport_label(transport))
    started = time.monotonic()
    started_at = now_kst().strftime("%Y-%m-%d %H:%M:%S")
    response_bytes = b""
    ok = False
    error_text = None
    exception_code = None
    try:
        sock.sendall(bytes(request))
        deadline = time.monotonic() + CHINT_RESPONSE_TIMEOUT_SEC
        frame = None
        while frame is None:
            frame = _chint_extract_frame(transport, buf)
            if frame is None:
                _chint_recv_more(sock, buf, deadline)
        response_bytes = frame
        if transport == "modbusTcp":
            regs = parse_chint_modbus_tcp_response(
                frame,
                expected_transaction_id=tx_id,
                expected_unit_id=unit_id,
                expected_qty=qty,
            )
        else:
            regs = parse_chint_rtu_response(frame, expected_unit_id=unit_id, expected_qty=qty)
        ok = True
        return regs
    except ChintModbusError as exc:
        error_text = exc.message
        exception_code = exc.exception_code
        if not response_bytes and buf:
            response_bytes = bytes(buf)
            del buf[:]
        raise
    except OSError as exc:
        error_text = "전송 오류: %s" % exc
        raise ChintModbusError(error_text)
    finally:
        logs.append({
            "label": label,
            "start": start,
            "qty": qty,
            "functionCode": CHINT_FUNCTION_READ_INPUT_REGISTERS,
            "unitId": unit_id,
            "transport": transport,
            "transportLabel": _chint_transport_label(transport),
            "requestHex": format_hex_bytes(request),
            "responseHex": format_hex_bytes(response_bytes) if response_bytes else "",
            "ok": ok,
            "error": error_text,
            "exceptionCode": exception_code,
            "elapsedMs": int(round((time.monotonic() - started) * 1000)),
            "time": started_at,
        })


def _chint_connect(addrs, port, timeout):
    last_error = None
    for addr in addrs:
        sock = None
        try:
            sock = socket.create_connection((addr, port), timeout=timeout)
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            return sock
        except OSError as exc:
            last_error = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    if last_error is not None:
        raise InverterRelayError(
            "UPSTREAM_UNREACHABLE",
            "인버터에 연결하지 못했습니다. 호스트·포트와 현장 인터넷 연결을 확인해 주세요.",
            502,
        )
    raise InverterRelayError("UPSTREAM_UNREACHABLE", "인버터에 연결하지 못했습니다.", 502)


def _chint_error_to_relay(exc):
    if exc.is_timeout:
        return InverterRelayError(
            "CHINT_TIMEOUT",
            "%s — 배선·Unit ID·전송 방식(RTU over TCP / Modbus TCP)과 TCP 포트(502 / 8899 / 26)를 확인해 주세요."
            % exc.message,
            504,
        )
    if exc.exception_code is not None:
        return InverterRelayError("CHINT_EXCEPTION", exc.message, 502)
    return InverterRelayError("INVALID_RESPONSE", exc.message, 502)


def chint_read_status(addrs, port, unit_id, transport):
    """0x0000~0x0045(70개) FC04 읽기 → 해석 dict.

    장비가 긴 블록(70개)을 예외 응답으로 거부하면 두 블록(0x0000×32, 0x0020×38)으로
    나눠 다시 읽는다. 타임아웃·CRC 오류 등은 재시도하지 않는다(Dart 클라이언트와 동일).
    반환 dict 에는 진단용 `rawHex` 요청/응답 로그가 함께 들어간다.
    """
    logs = []
    sock = _chint_connect(addrs, port, CHINT_CONNECT_TIMEOUT_SEC)
    buf = bytearray()
    tx_state = {"tx_id": 0}
    try:
        try:
            registers = chint_read_input_registers(
                sock, buf, transport, unit_id, CHINT_BLOCK_START, CHINT_BLOCK_QTY, tx_state, logs
            )
        except ChintModbusError as exc:
            if exc.exception_code is None:
                raise
            first = chint_read_input_registers(
                sock, buf, transport, unit_id,
                CHINT_SPLIT_FIRST_START, CHINT_SPLIT_FIRST_QTY, tx_state, logs,
            )
            second = chint_read_input_registers(
                sock, buf, transport, unit_id,
                CHINT_SPLIT_SECOND_START, CHINT_SPLIT_SECOND_QTY, tx_state, logs,
            )
            registers = first + second
    except ChintModbusError as exc:
        raise _chint_error_to_relay(exc)
    finally:
        try:
            sock.close()
        except OSError:
            pass
    try:
        status = parse_chint_status(registers)
    except ChintModbusError as exc:
        raise _chint_error_to_relay(exc)
    status["rawHex"] = logs
    return status


def clean_chint_unit_id(value):
    if value is None or str(value).strip() == "":
        return CHINT_DEFAULT_UNIT_ID
    unit_id = _as_int(value, "unitId", "INVALID_UNIT_ID")
    if unit_id < CHINT_UNIT_ID_MIN or unit_id > CHINT_UNIT_ID_MAX:
        raise InverterRelayError("INVALID_UNIT_ID", "Unit ID는 1~247 사이여야 합니다.", 400)
    return unit_id


def clean_chint_transport(value):
    text = str(value or "").strip().lower()
    if not text:
        return CHINT_DEFAULT_TRANSPORT
    if text in ("rtuovertcp", "rtu_over_tcp", "rtu"):
        return "rtuOverTcp"
    if text in ("modbustcp", "modbus_tcp", "mbap", "tcp"):
        return "modbusTcp"
    raise InverterRelayError(
        "INVALID_TRANSPORT", "modbusTransport는 rtuOverTcp 또는 modbusTcp 중 하나여야 합니다.", 400
    )


# --- 금비전자 / REMS 표준 프로토콜 (읽기 전용) ---------------------------------
#  kaco_monitor_app/lib/rems_protocol_client.dart 의 프레임·검증·해석 규칙을
#  Python 표준 라이브러리(socket)로 그대로 옮긴 구현. 요청 Command 0x01(상태)만 보낸다.


class RemsProtocolError(Exception):
    """REMS 프레임·전송 오류."""

    def __init__(self, message, is_timeout=False):
        super().__init__(message)
        self.message = message
        self.is_timeout = is_timeout


def rems_crc16_modbus(data):
    """CRC16-Modbus (초기값 0xFFFF · 반사 다항식 0xA001)."""
    return chint_crc16_modbus(data)


def rems_append_crc16(body):
    """본문 끝에 CRC16-Modbus 를 Low byte → High byte 순서로 붙인다."""
    crc = rems_crc16_modbus(body)
    return list(body) + [crc & 0xFF, (crc >> 8) & 0xFF]


def build_rems_request(station_id):
    """REMS 상태 요청: 7E | 국번 | 01 | CRC16(Low) | CRC16(High). 국번 1이면 7E 01 01 D1 88."""
    if station_id < REMS_STATION_ID_MIN or station_id > REMS_STATION_ID_MAX:
        raise RemsProtocolError(
            "국번(Station ID)은 %d~%d 사이여야 합니다 (현재 %d)"
            % (REMS_STATION_ID_MIN, REMS_STATION_ID_MAX, station_id)
        )
    return rems_append_crc16([REMS_SOP, station_id & 0xFF, REMS_CMD_REQUEST])


def _rems_u16(data, offset):
    return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF)


def _rems_u64(data, offset):
    value = 0
    for i in range(8):
        value = (value << 8) | (data[offset + i] & 0xFF)
    return value


def parse_rems_status(data, station_id=1, data_length=REMS_DATA_LENGTH, frame_hex=""):
    """REMS 태양광 데이터 26바이트 → 실시간 값 dict (Dart RemsStatus 와 같은 필드)."""
    if len(data) < REMS_DATA_LENGTH:
        raise RemsProtocolError(
            "REMS 데이터가 짧습니다 (%d바이트, 기대 %d바이트)" % (len(data), REMS_DATA_LENGTH)
        )
    d = [int(v) & 0xFF for v in data[:REMS_DATA_LENGTH]]
    pv_v = _rems_u16(d, 0)
    pv_c = _rems_u16(d, 2)
    pv_w = _rems_u16(d, 4)
    grid_v = _rems_u16(d, 6)
    grid_c = _rems_u16(d, 8)
    out_w = _rems_u16(d, 10)
    pf_pct = _rems_u16(d, 12) / 10.0
    freq_hz = _rems_u16(d, 14) / 10.0
    total_wh = _rems_u64(d, 16)
    fault = _rems_u16(d, 24)
    fault_labels = [REMS_FAULT_BIT_LABELS[b] for b in range(0, 13) if fault & (1 << b)]
    event_labels = [REMS_FAULT_BIT_LABELS[b] for b in range(1, 13) if fault & (1 << b)]
    operating = (fault & 0x0001) == 0
    is_fault = (fault & REMS_FAULT_EVENT_MASK) != 0
    if is_fault:
        status_text = "고장"
    elif not operating:
        status_text = "미작동 (대기·야간)"
    else:
        status_text = "발전 중" if out_w > 0 else "운전 중"
    if is_fault:
        names = ", ".join(event_labels[:4])
        more = " 외 %d개" % (len(event_labels) - 4) if len(event_labels) > 4 else ""
        status_sub = "고장 비트 0x%04X · %s%s" % (fault, names, more)
    elif not operating:
        status_sub = "고장 비트 0x%04X · 비트 0=1 (인버터 미작동)" % fault
    else:
        status_sub = "고장 비트 0x%04X · 정상" % fault
    eff_pct = None if pv_w <= 0 else out_w / pv_w * 100.0
    return {
        "stationId": station_id,
        "dataLength": data_length,
        "pvVoltageV": pv_v,
        "pvCurrentA": pv_c,
        "pvPowerW": pv_w,
        "pvPowerKw": pv_w / 1000.0,
        "gridVoltageV": grid_v,
        "gridCurrentA": grid_c,
        "outputPowerW": out_w,
        "outputPowerKw": out_w / 1000.0,
        "powerFactorPct": pf_pct,
        "frequencyHz": freq_hz,
        "totalWh": total_wh,
        "totalKwh": total_wh / 1000.0,
        "faultCode": fault,
        "faultHex": "0x%04X" % fault,
        "isOperating": operating,
        "isFault": is_fault,
        "faultLabels": fault_labels,
        "faultEventLabels": event_labels,
        "efficiencyPct": eff_pct,
        "statusText": status_text,
        "statusSub": status_sub,
        "dataHex": format_hex_bytes(d),
        "frameHex": frame_hex,
    }


def parse_rems_response(frame, expected_station_id):
    """REMS 응답 프레임(33바이트) 검증·해석. 실패하면 RemsProtocolError."""
    frame = bytes(frame or b"")
    raw = format_hex_bytes(frame) if frame else ""
    if len(frame) < 5:
        raise RemsProtocolError("잘못된 응답: 프레임이 너무 짧음 (%d바이트) raw=%s" % (len(frame), raw))
    if (frame[0] & 0xFF) != REMS_SOP:
        raise RemsProtocolError("SOP 불일치: 0x%02X (기대 0x7E) raw=%s" % (frame[0] & 0xFF, raw))
    station = frame[1] & 0xFF
    if station != expected_station_id:
        raise RemsProtocolError(
            "국번 불일치 (응답 %d, 기대 %d) raw=%s" % (station, expected_station_id, raw)
        )
    cmd = frame[2] & 0xFF
    if cmd != REMS_CMD_RESPONSE:
        raise RemsProtocolError(
            "예상치 않은 Command 0x%02X (기대 0x02) raw=%s" % (cmd, raw)
        )
    data_len = ((frame[3] & 0xFF) << 8) | (frame[4] & 0xFF)
    if data_len != REMS_DATA_LENGTH:
        raise RemsProtocolError(
            "데이터 길이 %d바이트 (REMS 태양광 표준 %d바이트와 다름) raw=%s"
            % (data_len, REMS_DATA_LENGTH, raw)
        )
    total = 5 + data_len + 2
    if len(frame) < total:
        raise RemsProtocolError(
            "프레임이 덜 왔습니다 (%d바이트, 기대 %d바이트) raw=%s" % (len(frame), total, raw)
        )
    body = list(frame[: 5 + data_len])
    got = (frame[5 + data_len] & 0xFF) | ((frame[5 + data_len + 1] & 0xFF) << 8)
    calc = rems_crc16_modbus(body)
    if got != calc:
        raise RemsProtocolError(
            "CRC16 불일치 (받은 0x%04X, 계산 0x%04X) raw=%s" % (got, calc, raw)
        )
    return parse_rems_status(
        body[5:], station_id=station, data_length=data_len, frame_hex=raw
    )


def _rems_timeout_message():
    return "응답 시간 초과 (%dms 동안 응답 없음)" % int(round(REMS_RESPONSE_TIMEOUT_SEC * 1000))


def _rems_extract_frame(buf):
    """buf 앞의 0x7E 를 찾아 완전한 응답 프레임을 꺼낸다. 아직 덜 왔으면 None.

    앞쪽 잡음 바이트는 버리고, DataLen 이 비정상(0 또는 250 초과)이면 받은 만큼 돌려
    파서가 길이·raw HEX 와 함께 오류를 설명하게 한다.
    """
    while buf and (buf[0] & 0xFF) != REMS_SOP:
        del buf[0]
    if len(buf) < 5:
        return None
    data_len = ((buf[3] & 0xFF) << 8) | (buf[4] & 0xFF)
    if data_len == 0 or data_len > REMS_MAX_DATA_LENGTH:
        frame = bytes(buf)
        del buf[:]
        return frame
    total = 5 + data_len + 2
    if len(buf) < total:
        return None
    frame = bytes(buf[:total])
    del buf[:total]
    return frame


def _rems_recv_more(sock, buf, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RemsProtocolError(_rems_timeout_message(), is_timeout=True)
    sock.settimeout(remaining)
    try:
        chunk = sock.recv(4096)
    except socket.timeout:
        raise RemsProtocolError(_rems_timeout_message(), is_timeout=True)
    except OSError as exc:
        raise RemsProtocolError("소켓 오류: %s" % exc)
    if not chunk:
        raise RemsProtocolError("연결이 닫혔습니다 (상대방이 연결을 끊음)")
    buf.extend(chunk)
    if len(buf) > REMS_MAX_FRAME_BYTES:
        raise RemsProtocolError("응답이 너무 큽니다 (%d바이트 초과)" % REMS_MAX_FRAME_BYTES)


def _rems_connect(addrs, port, timeout):
    last_error = None
    for addr in addrs:
        sock = None
        try:
            sock = socket.create_connection((addr, port), timeout=timeout)
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            return sock
        except OSError as exc:
            last_error = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    if last_error is not None:
        raise InverterRelayError(
            "UPSTREAM_UNREACHABLE",
            "인버터에 연결하지 못했습니다. 호스트·포트와 현장 인터넷 연결을 확인해 주세요.",
            502,
        )
    raise InverterRelayError("UPSTREAM_UNREACHABLE", "인버터에 연결하지 못했습니다.", 502)


def _rems_error_to_relay(exc):
    if exc.is_timeout:
        return InverterRelayError(
            "REMS_TIMEOUT",
            "%s — 배선·국번(Station ID)·변환기 시리얼(9600 bps 8N1)·TCP Server 포트(8234·8899·20108 등)를 확인해 주세요."
            % exc.message,
            504,
        )
    return InverterRelayError("INVALID_RESPONSE", exc.message, 502)


def rems_read_status(addrs, port, station_id):
    """REMS 상태 요청(0x01) → 응답(0x02, 26바이트) 파싱. 반환 dict 에 진단용 rawHex 로그 포함."""
    logs = []
    request = build_rems_request(station_id)
    label = "REMS 상태 요청 (0x01) · 국번 %d" % station_id
    started = time.monotonic()
    started_at = now_kst().strftime("%Y-%m-%d %H:%M:%S")
    response_bytes = b""
    ok = False
    error_text = None
    buf = bytearray()
    sock = _rems_connect(addrs, port, REMS_CONNECT_TIMEOUT_SEC)
    try:
        sock.sendall(bytes(request))
        deadline = time.monotonic() + REMS_RESPONSE_TIMEOUT_SEC
        frame = None
        while frame is None:
            frame = _rems_extract_frame(buf)
            if frame is None:
                _rems_recv_more(sock, buf, deadline)
        response_bytes = frame
        status = parse_rems_response(frame, expected_station_id=station_id)
        ok = True
    except RemsProtocolError as exc:
        error_text = exc.message
        if not response_bytes and buf:
            response_bytes = bytes(buf)
            del buf[:]
        raise _rems_error_to_relay(exc)
    except OSError as exc:
        error_text = "전송 오류: %s" % exc
        raise InverterRelayError("INVALID_RESPONSE", error_text, 502)
    finally:
        try:
            sock.close()
        except OSError:
            pass
        logs.append({
            "label": label,
            "stationId": station_id,
            "requestHex": format_hex_bytes(request),
            "responseHex": format_hex_bytes(response_bytes) if response_bytes else "",
            "ok": ok,
            "error": error_text,
            "elapsedMs": int(round((time.monotonic() - started) * 1000)),
            "time": started_at,
        })
    status["rawHex"] = logs
    return status


def clean_rems_station_id(value):
    if value is None or str(value).strip() == "":
        return REMS_DEFAULT_STATION_ID
    try:
        station = int(str(value).strip())
    except (TypeError, ValueError):
        raise InverterRelayError(
            "INVALID_STATION_ID", "국번(Station ID)은 1~255 사이 숫자여야 합니다.", 400
        )
    if station < REMS_STATION_ID_MIN or station > REMS_STATION_ID_MAX:
        raise InverterRelayError(
            "INVALID_STATION_ID", "국번(Station ID)은 1~255 사이 숫자여야 합니다.", 400
        )
    return station


def build_inverter_request(payload):
    if not isinstance(payload, dict):
        raise InverterRelayError("INVALID_REQUEST", "요청 본문은 JSON 객체여야 합니다.", 400)
    itype = normalize_inverter_type(payload.get("type"))
    if not itype:
        raise InverterRelayError(
            "INVALID_TYPE",
            "인버터 종류(type)는 kaco_wms, sma_webbox, hyundaiChint 또는 rems 중 하나여야 합니다.",
            400,
        )
    host = clean_inverter_host(payload.get("host"))
    port = clean_inverter_port(payload.get("port"), inverter_default_port(itype))
    force_raw = payload.get("force")
    force = force_raw is True or str(force_raw).strip().lower() in ("1", "true", "yes", "on")
    req = {"type": itype, "host": host, "port": port}
    if itype == INVERTER_TYPE_KACO:
        command = _as_int(payload.get("command"), "command", "COMMAND_NOT_ALLOWED")
        if command not in KACO_ALLOWED_COMMANDS:
            raise InverterRelayError(
                "COMMAND_NOT_ALLOWED",
                "조회 명령만 허용됩니다 (허용: 1 상태, 100 발전량, 27 일 상세, 28 일 합계, 29 월 합계).",
                400,
            )
        args = []
        if command in KACO_STAT_COMMANDS:
            raw_args = payload.get("args")
            if isinstance(raw_args, list):
                if len(raw_args) != 4:
                    raise InverterRelayError("INVALID_ARGS", "통계 조회 args는 [group, year, month, day] 4개여야 합니다.", 400)
                group, year, month, day = raw_args
            else:
                group = payload.get("group")
                year = payload.get("year")
                month = payload.get("month")
                day = payload.get("day", 1)
            group = _as_int(group, "group")
            year = _as_int(year, "year")
            month = _as_int(month, "month")
            day = _as_int(day, "day")
            if group < 0 or group > KACO_MAX_GROUP:
                raise InverterRelayError("INVALID_ARGS", "통계 group은 0~6 사이여야 합니다.", 400)
            if year < 2000 or year > 2100 or month < 1 or month > 12:
                raise InverterRelayError("INVALID_ARGS", "날짜(year, month)가 올바르지 않습니다.", 400)
            try:
                datetime(year, month, day)
            except ValueError:
                raise InverterRelayError("INVALID_ARGS", "날짜(year, month, day)가 올바르지 않습니다.", 400)
            args = [group, year, month, day]
        req["command"] = command
        req["args"] = args
    elif itype == INVERTER_TYPE_SMA:
        proc = str(payload.get("proc") or "").strip()
        if proc not in SMA_ALLOWED_PROCS:
            raise InverterRelayError(
                "PROC_NOT_ALLOWED",
                "조회 프로시저만 허용됩니다 (GetPlantOverview, GetDevices, GetProcessData).",
                400,
            )
        password = str(payload.get("password") or "").strip()
        if len(password) > 128:
            raise InverterRelayError("INVALID_PASSWORD", "WebBox 비밀번호가 너무 깁니다.", 400)
        password_md5 = hashlib.md5(password.encode("utf-8")).hexdigest() if password else ""
        req["proc"] = proc
        req["passwordMd5"] = password_md5
        if proc == "GetProcessData":
            req["params"] = sanitize_sma_process_params(payload.get("params"))
    elif itype == INVERTER_TYPE_REMS:
        # 금비전자 / REMS 표준 — 상태 요청(Command 0x01)만 (명령 선택 불가). stationId(또는 unitId) = 국번
        station_raw = payload.get("stationId")
        if station_raw is None:
            station_raw = payload.get("unitId")
        req["stationId"] = clean_rems_station_id(station_raw)
    else:
        # 현대/Chint (CPS 403X Modbus) — FC04 Read Input Registers 조회만 (명령·기능 코드 선택 불가)
        req["unitId"] = clean_chint_unit_id(payload.get("unitId"))
        req["modbusTransport"] = clean_chint_transport(payload.get("modbusTransport"))
    return req, force


def execute_inverter_query(req):
    host = req["host"]
    port = req["port"]
    _clean_host, addrs = resolve_inverter_target(host, port)
    if req["type"] == "kaco_wms":
        host_for_url = "[%s]" % host if ":" in host else host
        base_url = "http://%s:%d" % (host_for_url, port)
        command = req["command"]
        args = req.get("args") or []
        rc, root = kaco_request(base_url, host, port, addrs, command, args)
        if command == 1:
            if rc != 1:
                raise InverterRelayError("KACO_RESPONSE_CODE", "상태 조회 응답코드가 %d 입니다 (기대 1)." % rc, 502)
            return {"ok": True, "type": "kaco_wms", "command": 1, "status": parse_kaco_status(root)}
        if command == 100:
            if rc != 100:
                raise InverterRelayError("KACO_RESPONSE_CODE", "발전량 조회 응답코드가 %d 입니다 (기대 100)." % rc, 502)
            return {
                "ok": True,
                "type": "kaco_wms",
                "command": 100,
                "yield": {
                    "today_kwh": _xml_int(_xml_node_text(root, "today")) / 10.0,
                    "total_kwh": _xml_int(_xml_node_text(root, "total")) / 10.0,
                },
            }
        group, year, month, day = args
        date_text = "%04d-%02d-%02d" % (year, month, day)
        if command == 27:
            if rc == -1:
                return {
                    "ok": True, "type": "kaco_wms", "command": 27, "group": group,
                    "date": date_text, "available": False, "points": [],
                }
            if rc != 27:
                raise InverterRelayError("KACO_RESPONSE_CODE", "일 상세 통계 응답코드가 %d 입니다 (기대 27)." % rc, 502)
            return {
                "ok": True, "type": "kaco_wms", "command": 27, "group": group,
                "date": date_text, "available": True, "points": parse_kaco_day_points(root),
            }
        if command == 28:
            if rc == -1:
                return {
                    "ok": True, "type": "kaco_wms", "command": 28, "group": group,
                    "date": date_text, "available": False, "value": None,
                }
            if rc != 28:
                raise InverterRelayError("KACO_RESPONSE_CODE", "일 합계 통계 응답코드가 %d 입니다 (기대 28)." % rc, 502)
            return {
                "ok": True, "type": "kaco_wms", "command": 28, "group": group,
                "date": date_text, "available": True,
                "value": _xml_int(_xml_node_text(root, "iSumDayStatisticsData")) / 10.0,
            }
        if rc == -1:
            return {
                "ok": True, "type": "kaco_wms", "command": 29, "group": group,
                "year": year, "month": month, "available": False, "value": None,
            }
        if rc != 29:
            raise InverterRelayError("KACO_RESPONSE_CODE", "월 합계 통계 응답코드가 %d 입니다 (기대 29)." % rc, 502)
        return {
            "ok": True, "type": "kaco_wms", "command": 29, "group": group,
            "year": year, "month": month, "available": True,
            "value": _xml_int(_xml_node_text(root, "iSumMonthStatisticsData")) / 10.0,
        }

    if req["type"] == INVERTER_TYPE_SMA:
        proc = req["proc"]
        password_md5 = req.get("passwordMd5", "")
        if proc == "GetProcessData":
            result = sma_process_data(host, port, addrs, password_md5, req.get("params") or {"devices": []})
        else:
            result = sma_call(host, port, addrs, proc, password_md5, None)
        return {"ok": True, "type": "sma_webbox", "proc": proc, "result": result}

    if req["type"] == INVERTER_TYPE_REMS:
        # 금비전자 / REMS 표준: 상태 요청(0x01) → 응답(0x02, 26바이트) 파싱 (읽기 전용)
        rems_status = rems_read_status(addrs, port, req["stationId"])
        return {
            "ok": True,
            "type": INVERTER_TYPE_REMS,
            "stationId": req["stationId"],
            "status": rems_status,
        }

    # 현대/Chint (CPS 403X Modbus): FC04 0x0000~0x0045 블록 읽기 (긴 블록 예외 시 32+38 자동 분할)
    status = chint_read_status(addrs, port, req["unitId"], req["modbusTransport"])
    return {
        "ok": True,
        "type": INVERTER_TYPE_CHINT,
        "unitId": req["unitId"],
        "modbusTransport": req["modbusTransport"],
        "status": status,
    }


_INVERTER_CACHE = OrderedDict()  # cache_key -> (monotonic_time, response dict)
_INVERTER_CACHE_LOCK = threading.Lock()


def reset_inverter_cache():
    with _INVERTER_CACHE_LOCK:
        _INVERTER_CACHE.clear()


def inverter_cache_key(req):
    canonical = json.dumps(req, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _inverter_cache_get(key, now):
    with _INVERTER_CACHE_LOCK:
        entry = _INVERTER_CACHE.get(key)
        if entry is None:
            return None
        stamp, payload = entry
        age = now - stamp
        if age > INVERTER_CACHE_TTL_SEC:
            _INVERTER_CACHE.pop(key, None)
            return None
        _INVERTER_CACHE.move_to_end(key)
        out = dict(payload)
        out["cached"] = True
        out["cacheAgeSeconds"] = round(age, 1)
        return out


def _inverter_cache_put(key, payload, now):
    with _INVERTER_CACHE_LOCK:
        _INVERTER_CACHE[key] = (now, dict(payload))
        _INVERTER_CACHE.move_to_end(key)
        while len(_INVERTER_CACHE) > INVERTER_CACHE_MAX_ENTRIES:
            _INVERTER_CACHE.popitem(last=False)


def inverter_query(payload):
    req, force = build_inverter_request(payload)
    cache_key = inverter_cache_key(req)
    now = time.monotonic()
    if not force:
        cached = _inverter_cache_get(cache_key, now)
        if cached is not None:
            return cached
    result = execute_inverter_query(req)
    stamp = now_kst().strftime("%Y-%m-%d %H:%M:%S")
    result["cached"] = False
    result["fetchedAt"] = stamp
    _inverter_cache_put(cache_key, result, time.monotonic())
    return result


# --- 발전소 목록 저장 (토큰 ID별 JSON 파일) ----------------------------------

_INVERTER_SITES_LOCK = threading.Lock()


def _inverter_token_key(token_id):
    text = str(token_id or "").strip()
    if text.lower().startswith("account:"):
        return "account:" + text.split(":", 1)[1].strip().lower()
    return text.upper() or "ANON"


def inverter_owner_key(token, ctx=None):
    """발전소 목록 저장 키. 계정 세션이면 account:<username>, 일반 토큰이면 기존처럼 token_id."""
    ctx = ctx or {}
    account = normalize_account_username(ctx.get("account"))
    if account:
        return "account:" + account
    token_id, _expires = inspect_token_for_stats(token)
    return _inverter_token_key(token_id)


def _inverter_store_load():
    path = get_inverter_sites_file()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {"version": 1, "sites": {}}
    if not isinstance(data, dict) or not isinstance(data.get("sites"), dict):
        return {"version": 1, "sites": {}}
    return data


def _inverter_store_save(store):
    directory = get_inverter_data_dir()
    os.makedirs(directory, exist_ok=True)
    path = get_inverter_sites_file()
    tmp = path + ".tmp.%d.%d" % (os.getpid(), threading.get_ident())
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(store, handle, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def sanitize_inverter_site(raw):
    if not isinstance(raw, dict):
        raise InverterRelayError("INVALID_SITE", "발전소 항목이 올바르지 않습니다.", 400)
    site_id = str(raw.get("id") or "").strip()
    if not _SITE_ID_RE.match(site_id):
        site_id = "site-" + secrets.token_hex(4)
    name = str(raw.get("name") or "").strip()[:60] or "발전소"
    itype = normalize_inverter_type(raw.get("type"))
    if not itype:
        raise InverterRelayError(
            "INVALID_SITE",
            "발전소 '%s'의 종류(type)는 kaco_wms, sma_webbox, hyundaiChint 또는 rems 중 하나여야 합니다." % name,
            400,
        )
    default_port = inverter_default_port(itype)
    host_raw = str(raw.get("host") or "").strip()
    if not host_raw:
        raise InverterRelayError("INVALID_SITE", "발전소 '%s'의 호스트(DDNS 또는 공인 IP)를 입력해 주세요." % name, 400)
    host = clean_inverter_host(host_raw)
    port = clean_inverter_port(raw.get("port"), default_port)
    password = ""
    if itype == INVERTER_TYPE_SMA:
        password = str(raw.get("password") or "").strip()
        if len(password) > 128:
            raise InverterRelayError("INVALID_SITE", "발전소 '%s'의 WebBox 비밀번호가 너무 깁니다." % name, 400)
    site = {"id": site_id, "name": name, "type": itype, "host": host, "port": port, "password": password}
    if itype == INVERTER_TYPE_CHINT:
        # 현대/Chint CPS Modbus 전용 필드: 모델 메모·Unit ID(1~247, 기본 1)·전송 방식(기본 rtuOverTcp)
        model = str(raw.get("model") or "").strip()[:60]
        unit_raw = raw.get("unitId")
        if unit_raw is None or str(unit_raw).strip() == "":
            unit_id = CHINT_DEFAULT_UNIT_ID
        else:
            if isinstance(unit_raw, bool):
                unit_id = -1
            else:
                try:
                    unit_id = int(str(unit_raw).strip())
                except (TypeError, ValueError):
                    unit_id = -1
            if unit_id < CHINT_UNIT_ID_MIN or unit_id > CHINT_UNIT_ID_MAX:
                raise InverterRelayError(
                    "INVALID_SITE", "발전소 '%s'의 Unit ID(unitId)는 1~247 사이 숫자여야 합니다." % name, 400
                )
        transport_raw = str(raw.get("modbusTransport") or "").strip().lower()
        if not transport_raw:
            transport = CHINT_DEFAULT_TRANSPORT
        elif transport_raw in ("rtuovertcp", "rtu_over_tcp", "rtu"):
            transport = "rtuOverTcp"
        elif transport_raw in ("modbustcp", "modbus_tcp", "mbap", "tcp"):
            transport = "modbusTcp"
        else:
            raise InverterRelayError(
                "INVALID_SITE",
                "발전소 '%s'의 전송 방식(modbusTransport)은 rtuOverTcp 또는 modbusTcp 중 하나여야 합니다." % name,
                400,
            )
        site["model"] = model
        site["unitId"] = unit_id
        site["modbusTransport"] = transport
    if itype == INVERTER_TYPE_REMS:
        # 금비전자 / REMS 표준 전용 필드: unitId = 국번(Station ID, 1~255, 기본 1)
        unit_raw = raw.get("stationId")
        if unit_raw is None:
            unit_raw = raw.get("unitId")
        if unit_raw is None or str(unit_raw).strip() == "":
            station_id = REMS_DEFAULT_STATION_ID
        else:
            if isinstance(unit_raw, bool):
                station_id = -1
            else:
                try:
                    station_id = int(str(unit_raw).strip())
                except (TypeError, ValueError):
                    station_id = -1
            if station_id < REMS_STATION_ID_MIN or station_id > REMS_STATION_ID_MAX:
                raise InverterRelayError(
                    "INVALID_SITE",
                    "발전소 '%s'의 국번(Station ID, unitId)은 1~255 사이 숫자여야 합니다." % name,
                    400,
                )
        site["unitId"] = station_id
    return site


def _inverter_sites_public_list(sites):
    """저장된 발전소 목록에서 조회용 필드만 골라 돌려준다(파일·Supabase 공통)."""
    if not isinstance(sites, list):
        return []
    out = []
    for item in sites:
        if isinstance(item, dict):
            out.append({name: item.get(name) for name in _SITE_READONLY_KEYS if name in item})
    return out


def _supabase_inverter_sites_get(key):
    query = "token_id=%s&select=sites&limit=1" % _supabase_eq(key)
    _status, data = supabase_rest_request("GET", "inverter_sites", query=query)
    if not isinstance(data, list) or not data:
        return []
    row = data[0]
    sites = row.get("sites") if isinstance(row, dict) else None
    return sites if isinstance(sites, list) else []


def _supabase_inverter_sites_put(key, sites):
    """token_id 기준 upsert(없으면 삽입, 있으면 sites·updated_at 갱신)."""
    row = {
        "token_id": key,
        "sites": sites,
        "updated_at": now_kst().isoformat(timespec="seconds"),
    }
    supabase_rest_request(
        "POST",
        "inverter_sites",
        body=row,
        prefer="resolution=merge-duplicates,return=representation",
    )


def inverter_sites_list(token_id):
    key = _inverter_token_key(token_id)
    if supabase_configured():
        try:
            sites = _supabase_inverter_sites_get(key)
        except SupabaseError as exc:
            _supabase_log_failure("inverter_sites.get", exc)
            raise InverterRelayError("SITES_LOAD_FAILED", "발전소 목록을 불러오지 못했습니다.", 500) from None
        return _inverter_sites_public_list(sites)
    with _INVERTER_SITES_LOCK:
        store = _inverter_store_load()
        sites = store.get("sites", {}).get(key, [])
    return _inverter_sites_public_list(sites)


def inverter_sites_save(token_id, raw_sites):
    if not isinstance(raw_sites, list):
        raise InverterRelayError("INVALID_REQUEST", "sites는 배열이어야 합니다.", 400)
    if len(raw_sites) > INVERTER_MAX_SITES:
        raise InverterRelayError("TOO_MANY_SITES", "발전소는 최대 %d개까지 등록할 수 있습니다." % INVERTER_MAX_SITES, 400)
    cleaned = []
    seen_ids = set()
    for raw in raw_sites:
        site = sanitize_inverter_site(raw)
        if site["id"] in seen_ids:
            site["id"] = "site-" + secrets.token_hex(4)
        seen_ids.add(site["id"])
        cleaned.append(site)
    key = _inverter_token_key(token_id)
    if supabase_configured():
        try:
            _supabase_inverter_sites_put(key, cleaned)
        except SupabaseError as exc:
            _supabase_log_failure("inverter_sites.save", exc)
            raise InverterRelayError("SITES_SAVE_FAILED", "발전소 목록을 저장하지 못했습니다.", 500) from None
        return cleaned
    with _INVERTER_SITES_LOCK:
        store = _inverter_store_load()
        store.setdefault("sites", {})[key] = cleaned
        store["version"] = 1
        store["updatedAt"] = now_kst().strftime("%Y-%m-%d %H:%M:%S")
        _inverter_store_save(store)
    return cleaned


# ---------------------------------------------------------------------------
# 솔라뷰(SolarView) 전용 회원·발전소 저장 + 세션 — 설계 앱 저장소와 완전 분리
#
#  · 저장소: SUPABASE_URL·SUPABASE_SERVICE_ROLE_KEY 가 있고 solarview_users·solarview_sites
#    테이블이 있으면 Supabase REST(PostgREST), 아니면(환경변수 없음·테이블 없음)
#    INVERTER_DATA_DIR 의 solarview_users.json · solarview_sites.json 파일로 자동 폴백한다.
#  · 비밀번호: 시공사 계정과 같은 pbkdf2_sha256 + 랜덤 salt 해시(평문 저장 없음).
#  · 세션 토큰: sv_<b64payload>.<sig> — TOKEN_SECRET HMAC-SHA256 서명, 30일 만료.
#    acct_(설계 앱 계정)·AIN-(이용 토큰)과 접두사 네임스페이스가 달라 서로 거부된다.
# ---------------------------------------------------------------------------

_SOLARVIEW_LOCK = threading.Lock()
SOLARVIEW_TABLE_MISSING_CODES = ("42P01", "PGRST205", "PGRST106")


class SolarViewError(Exception):
    """솔라뷰 API에서 클라이언트에 돌려 줄 오류."""

    def __init__(self, code, message=None, status=400):
        text = message or SOLARVIEW_ERROR_MESSAGES.get(code, code)
        super().__init__(text)
        self.code = code
        self.message = text
        self.status = status


def solarview_error_payload(code):
    return {
        "ok": False,
        "error": code,
        "message": SOLARVIEW_ERROR_MESSAGES.get(code, code),
    }


def get_solarview_users_file():
    return os.path.join(get_inverter_data_dir(), "solarview_users.json")


def get_solarview_sites_file():
    return os.path.join(get_inverter_data_dir(), "solarview_sites.json")


# 솔라뷰 회원가입 동의 기록(약관 동의 시각 · 마케팅/안내 선택 동의).
#  · Supabase solarview_users 테이블에는 동의 컬럼이 없고(스키마를 바꾸지 않는다) PostgREST 에
#    없는 컬럼을 보내면 400 오류가 나므로, 동의 기록은 항상 로컬 JSON(solarview_consents.json)에만
#    따로 저장한다. Supabase 회원가입·로그인은 이 파일 때문에 절대 실패하지 않는다.
#  · Supabase 에도 같이 보관하고 싶다면 SQL Editor 에서:
#      alter table public.solarview_users add column if not exists terms_agreed_at timestamptz;
#      alter table public.solarview_users add column if not exists marketing_agreed boolean not null default false;
#    를 실행한 뒤 _SOLARVIEW_USER_COLUMNS · _solarview_user_insert_row · _solarview_user_from_row 에
#    매핑을 추가하면 된다.
SOLARVIEW_TERMS_VERSION = "2026-12-25"


def get_solarview_consents_file():
    return os.path.join(get_inverter_data_dir(), "solarview_consents.json")


def _solarview_parse_agreed(value):
    """동의 체크값 → bool. true/1/yes/on/y/동의 만 True (없거나 false 면 False)."""
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on", "y", "동의")


def get_solarview_consent(username):
    key = normalize_account_username(username)
    if not key:
        return None
    with _SOLARVIEW_LOCK:
        store = _solarview_store_load(get_solarview_consents_file(), "consents")
        item = store.get("consents", {}).get(key)
    return dict(item) if isinstance(item, dict) else None


def _solarview_consent_save(username, terms_agreed_at, marketing_agreed, now_text=None):
    key = normalize_account_username(username)
    if not key:
        return
    with _SOLARVIEW_LOCK:
        path = get_solarview_consents_file()
        store = _solarview_store_load(path, "consents")
        consents = store.setdefault("consents", {})
        consents[key] = {
            "termsAgreedAt": terms_agreed_at,
            "marketingAgreed": bool(marketing_agreed),
            "termsVersion": SOLARVIEW_TERMS_VERSION,
        }
        store["version"] = 1
        store["updatedAt"] = now_text or _account_now_text()
        _solarview_store_save(path, store)


def _solarview_consent_delete(username, now_text=None):
    """회원 동의 기록 1건 삭제(회원 영구 삭제 시 함께 정리) — 없으면 아무 일도 하지 않는다."""
    key = normalize_account_username(username)
    if not key:
        return
    with _SOLARVIEW_LOCK:
        path = get_solarview_consents_file()
        if not os.path.exists(path):
            return
        store = _solarview_store_load(path, "consents")
        consents = store.get("consents", {})
        if isinstance(consents, dict) and key in consents:
            del consents[key]
            store["version"] = 1
            store["updatedAt"] = now_text or _account_now_text()
            _solarview_store_save(path, store)


def _solarview_store_load(path, root_key):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {"version": 1, root_key: {}}
    if not isinstance(data, dict) or not isinstance(data.get(root_key), dict):
        return {"version": 1, root_key: {}}
    return data


def _solarview_store_save(path, store):
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp.%d.%d" % (os.getpid(), threading.get_ident())
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(store, handle, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


# 솔라뷰 이용 만료일(연납 구독) 기록 — solarview_consents.json 과 같은 원칙.
#  · Supabase solarview_users 테이블에는 만료일 컬럼이 없고(스키마를 바꾸지 않는다) PostgREST 에
#    없는 컬럼을 보내면 400 오류가 나므로, 만료일은 항상 로컬 JSON(solarview_subscriptions.json)에만
#    따로 저장한다. Supabase 회원가입·로그인은 이 파일 때문에 절대 실패하지 않는다.
#  · Supabase 에도 같이 보관하고 싶다면 SQL Editor 에서:
#      alter table public.solarview_users add column if not exists subscription_expires_at date;
#    를 실행한 뒤 _SOLARVIEW_USER_COLUMNS · _solarview_user_insert_row · _solarview_user_from_row 에
#    매핑을 추가하면 된다.
#  · 만료일이 없는 회원(미설정)은 무제한(기존 회원 호환)으로 동작한다.
#  · 만료일이 있는 회원은 그 날짜의 23:59:59(KST)까지 유효하고, 그 다음 날부터 만료된다.
#  · 연납 요금: 계정 1개 연 50,000원 고정(VAT 별도, VAT 포함 55,000원) — 동일 사업주 발전소는 기본 5개소까지 등록 가능(6개소 이상·대행 관리는 별도 문의).
#    발전소 0개소면 0원. 타인(안전관리자·시공사 등) 소유 발전소 대행 관리는 별도 협의.
SOLARVIEW_SUBSCRIPTION_ANNUAL_FEE = 50000
SOLARVIEW_VAT_RATE = 0.1
SOLARVIEW_SUBSCRIPTION_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def get_solarview_subscriptions_file():
    return os.path.join(get_inverter_data_dir(), "solarview_subscriptions.json")


def _solarview_parse_date_value(value):
    """'YYYY-MM-DD' → date. 형식·날짜가 틀리면 None."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not SOLARVIEW_SUBSCRIPTION_DATE_RE.match(text):
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%d").date()
    except ValueError:
        return None


def solarview_parse_date(value):
    """관리자 입력 만료일('YYYY-MM-DD') → date. 빈 값·형식 오류는 400 INVALID_DATE."""
    day = _solarview_parse_date_value(value)
    if day is None:
        raise SolarViewError("INVALID_DATE", status=400)
    return day


def solarview_add_years(day, years=1):
    """달력 기준 years 년 뒤 날짜(2월 29일은 다음 해 2월 28일로)."""
    try:
        return day.replace(year=day.year + int(years))
    except ValueError:
        return day.replace(year=day.year + int(years), day=28)


def solarview_annual_fee_ex_vat(site_count):
    """연납 요금(원, VAT 별도) — 계정 1개 연 50,000원 고정(발전소 1개소 이상 등록 시). 0개소면 0원."""
    count = int(site_count or 0)
    if count <= 0:
        return 0
    return SOLARVIEW_SUBSCRIPTION_ANNUAL_FEE


def solarview_annual_fee_inc_vat(ex_vat):
    """VAT 10% 포함 연납 요금(원) — round(exVat * 1.1)."""
    return int(round(float(ex_vat or 0) * (1 + SOLARVIEW_VAT_RATE)))


def get_solarview_subscription(username):
    key = normalize_account_username(username)
    if not key:
        return None
    with _SOLARVIEW_LOCK:
        store = _solarview_store_load(get_solarview_subscriptions_file(), "subscriptions")
        item = store.get("subscriptions", {}).get(key)
    return dict(item) if isinstance(item, dict) else None


def _solarview_subscription_save(username, expires_date, note=None, now_text=None):
    key = normalize_account_username(username)
    if not key:
        return
    with _SOLARVIEW_LOCK:
        path = get_solarview_subscriptions_file()
        store = _solarview_store_load(path, "subscriptions")
        subs = store.setdefault("subscriptions", {})
        entry = {
            "expiresAt": format_date_iso(expires_date),
            "updatedAt": now_text or _account_now_text(),
        }
        if note:
            entry["note"] = note
        subs[key] = entry
        store["version"] = 1
        store["updatedAt"] = now_text or _account_now_text()
        _solarview_store_save(path, store)


def _solarview_subscription_delete(username, now_text=None):
    key = normalize_account_username(username)
    if not key:
        return
    with _SOLARVIEW_LOCK:
        path = get_solarview_subscriptions_file()
        if not os.path.exists(path):
            return
        store = _solarview_store_load(path, "subscriptions")
        subs = store.get("subscriptions", {})
        if key in subs:
            del subs[key]
            store["version"] = 1
            store["updatedAt"] = now_text or _account_now_text()
            _solarview_store_save(path, store)


def solarview_expiry_status(username, now=None):
    """회원 만료 상태 {expiresAt, isExpired, daysLeft}. 미설정이면 expiresAt·daysLeft None, isExpired False(무제한)."""
    sub = get_solarview_subscription(username)
    expiry = _solarview_parse_date_value(sub.get("expiresAt")) if isinstance(sub, dict) else None
    if expiry is None:
        return {"expiresAt": None, "isExpired": False, "daysLeft": None}
    today = today_kst(now)
    return {
        "expiresAt": format_date_iso(expiry),
        "isExpired": today > expiry,
        "daysLeft": (expiry - today).days,
    }


def _solarview_missing_table(exc):
    """Supabase 에 테이블이 없거나 스키마에 노출되지 않았을 때 True(→ 파일 저장소로 폴백)."""
    if not isinstance(exc, SupabaseError):
        return False
    if exc.status == 404:
        return True
    return str(exc.code or "").upper() in SOLARVIEW_TABLE_MISSING_CODES


def _solarview_log_fallback(action, exc):
    safe_log(
        "solarview %s: Supabase 테이블을 쓸 수 없어 로컬 JSON으로 폴백합니다 (%s)" % (action, _error_text(exc)),
        get_supabase_service_key(),
        get_supabase_url(),
        get_token_secret(),
        get_admin_password(),
        get_key(),
        get_kepco_key(),
    )


def _solarview_user_from_row(row):
    if not isinstance(row, dict):
        return None
    return {
        "username": normalize_account_username(row.get("username")),
        "displayName": str(row.get("display_name") or ""),
        "passwordHash": str(row.get("password_hash") or ""),
        "active": bool(row.get("active", True)),
        "phone": row.get("phone") or None,
        "createdAt": _account_time_text(row.get("created_at")),
        "updatedAt": _account_time_text(row.get("updated_at")),
        "lastLoginAt": _account_time_text(row.get("last_login_at")),
    }


_SOLARVIEW_USER_COLUMNS = {
    "displayName": "display_name",
    "passwordHash": "password_hash",
    "active": "active",
    "phone": "phone",
    "lastLoginAt": "last_login_at",
    "updatedAt": "updated_at",
}


def _solarview_user_row_from_changes(changes):
    row = {}
    for field, value in changes.items():
        column = _SOLARVIEW_USER_COLUMNS.get(field)
        if not column:
            continue
        if column in ("last_login_at", "updated_at"):
            row[column] = _account_iso_text(value)
        else:
            row[column] = value
    return row


def _solarview_user_insert_row(user):
    return {
        "username": normalize_account_username(user.get("username")),
        "display_name": str(user.get("displayName") or ""),
        "password_hash": str(user.get("passwordHash") or ""),
        "active": bool(user.get("active", True)),
        "phone": user.get("phone") or None,
        "created_at": _account_iso_text(user.get("createdAt")),
        "updated_at": _account_iso_text(user.get("updatedAt")),
        "last_login_at": _account_iso_text(user.get("lastLoginAt")),
    }


def _supabase_solarview_user_get(username):
    query = "username=%s&select=*&limit=1" % _supabase_eq(username)
    _status, data = supabase_rest_request("GET", "solarview_users", query=query)
    if isinstance(data, list) and data:
        return _solarview_user_from_row(data[0])
    return None


def _supabase_solarview_users_all():
    query = "select=*&order=created_at.asc,username.asc"
    _status, data = supabase_rest_request("GET", "solarview_users", query=query)
    if not isinstance(data, list):
        return []
    return [item for item in (_solarview_user_from_row(row) for row in data) if item]


def _supabase_solarview_user_insert(user):
    row = _solarview_user_insert_row(user)
    _status, data = supabase_rest_request("POST", "solarview_users", body=row, prefer="return=representation")
    if isinstance(data, list) and data:
        saved = _solarview_user_from_row(data[0])
        if saved:
            return saved
    return dict(user)


def _supabase_solarview_user_update(username, changes):
    row = _solarview_user_row_from_changes(changes)
    query = "username=%s" % _supabase_eq(username)
    _status, data = supabase_rest_request(
        "PATCH", "solarview_users", query=query, body=row, prefer="return=representation"
    )
    if isinstance(data, list) and data:
        return _solarview_user_from_row(data[0])
    return None


def _supabase_solarview_sites_get(username):
    query = "username=%s&select=sites&limit=1" % _supabase_eq(username)
    _status, data = supabase_rest_request("GET", "solarview_sites", query=query)
    if not isinstance(data, list) or not data:
        return []
    row = data[0]
    sites = row.get("sites") if isinstance(row, dict) else None
    return sites if isinstance(sites, list) else []


def _supabase_solarview_sites_put(username, sites):
    row = {
        "username": username,
        "sites": sites,
        "updated_at": now_kst().isoformat(timespec="seconds"),
    }
    supabase_rest_request(
        "POST", "solarview_sites", body=row, prefer="resolution=merge-duplicates,return=representation"
    )


def _supabase_solarview_sites_all():
    query = "select=username,sites"
    _status, data = supabase_rest_request("GET", "solarview_sites", query=query)
    if not isinstance(data, list):
        return {}
    out = {}
    for row in data:
        if not isinstance(row, dict):
            continue
        name = normalize_account_username(row.get("username"))
        sites = row.get("sites")
        if name:
            out[name] = sites if isinstance(sites, list) else []
    return out


def get_solarview_user(username):
    key = normalize_account_username(username)
    if not key:
        return None
    if supabase_configured():
        try:
            return _supabase_solarview_user_get(key)
        except SupabaseError as exc:
            if not _solarview_missing_table(exc):
                _supabase_log_failure("solarview_users.get", exc)
                raise SolarViewError("STORAGE_ERROR", status=503) from None
            _solarview_log_fallback("solarview_users.get", exc)
    with _SOLARVIEW_LOCK:
        store = _solarview_store_load(get_solarview_users_file(), "users")
        user = store.get("users", {}).get(key)
    return dict(user) if isinstance(user, dict) else None


def list_solarview_users():
    if supabase_configured():
        try:
            records = _supabase_solarview_users_all()
        except SupabaseError as exc:
            if not _solarview_missing_table(exc):
                _supabase_log_failure("solarview_users.list", exc)
                raise SolarViewError("STORAGE_ERROR", status=503) from None
            _solarview_log_fallback("solarview_users.list", exc)
        else:
            records.sort(key=lambda item: (str(item.get("createdAt") or ""), str(item.get("username") or "")))
            return records
    with _SOLARVIEW_LOCK:
        store = _solarview_store_load(get_solarview_users_file(), "users")
        records = [dict(item) for item in store.get("users", {}).values() if isinstance(item, dict)]
    records.sort(key=lambda item: (str(item.get("createdAt") or ""), str(item.get("username") or "")))
    return records


def solarview_public_info(user):
    user = user or {}
    username = normalize_account_username(user.get("username"))
    consent = get_solarview_consent(username) or {}
    terms_agreed_at = consent.get("termsAgreedAt") or user.get("termsAgreedAt")
    marketing_agreed = consent.get("marketingAgreed", user.get("marketingAgreed", False))
    expiry = solarview_expiry_status(username)
    return {
        "username": username,
        "displayName": str(user.get("displayName") or ""),
        "phone": user.get("phone") or None,
        "active": bool(user.get("active", True)),
        "createdAt": user.get("createdAt"),
        "updatedAt": user.get("updatedAt"),
        "lastLoginAt": user.get("lastLoginAt"),
        "termsAgreedAt": terms_agreed_at,
        "marketingAgreed": bool(marketing_agreed),
        # 이용 만료일(연납 구독) — 미설정이면 무제한(expiresAt·daysLeft None, isExpired False)
        "expiresAt": expiry.get("expiresAt"),
        "isExpired": bool(expiry.get("isExpired")),
        "daysLeft": expiry.get("daysLeft"),
    }


def solarview_signup(data, now=None):
    """솔라뷰 회원가입 — 승인 대기(active=False)로 등록(관리자 활성화 후 로그인 가능 · 이용 토큰 불필요)."""
    data = data if isinstance(data, dict) else {}
    username = normalize_account_username(data.get("username"))
    if not is_valid_account_username(username):
        raise SolarViewError("INVALID_USERNAME", status=400)
    password = str(data.get("password") or "")
    if len(password) < ACCOUNT_SIGNUP_MIN_PASSWORD_LENGTH or len(password) > ACCOUNT_MAX_PASSWORD_LENGTH:
        raise SolarViewError("INVALID_PASSWORD", status=400)
    display_name = str(data.get("displayName") or data.get("name") or "").strip()
    if not display_name:
        raise SolarViewError("INVALID_DISPLAY_NAME", status=400)
    display_name = display_name[:ACCOUNT_MAX_DISPLAY_NAME_LENGTH]
    phone_raw = str(data.get("phone") or "").strip()
    if len(phone_raw) > ACCOUNT_MAX_PHONE_LENGTH:
        raise SolarViewError("INVALID_PHONE", status=400)
    # 회원가입 동의 — 기존 accounts 회원가입과 같은 기준(누락·false 모두 거부)
    if not _solarview_parse_agreed(data.get("termsAgreed")):
        raise SolarViewError("TERMS_NOT_AGREED", status=400)
    marketing_agreed = _solarview_parse_agreed(data.get("marketingAgreed"))
    terms_agreed_at = _as_kst(now).isoformat(timespec="seconds")
    now_text = _account_now_text(now)
    user = {
        "username": username,
        "displayName": display_name,
        "passwordHash": hash_account_password(password),
        "active": False,
        "phone": phone_raw or None,
        "termsAgreedAt": terms_agreed_at,
        "marketingAgreed": marketing_agreed,
        "createdAt": now_text,
        "updatedAt": now_text,
        "lastLoginAt": None,
    }
    if supabase_configured():
        try:
            with _SOLARVIEW_LOCK:
                if _supabase_solarview_user_get(username) is not None:
                    raise SolarViewError("USER_EXISTS", status=409)
                saved = _supabase_solarview_user_insert(user)
            # Supabase 행에는 동의 컬럼을 넣지 않고(스키마 무변경) 로컬 JSON 에만 따로 기록한다.
            _solarview_consent_save(username, terms_agreed_at, marketing_agreed, now_text)
            return saved
        except SupabaseError as exc:
            if not _solarview_missing_table(exc):
                _supabase_log_failure("solarview_users.insert", exc)
                if exc.status == 409:
                    raise SolarViewError("USER_EXISTS", status=409) from None
                raise SolarViewError("STORAGE_ERROR", status=503) from None
            _solarview_log_fallback("solarview_users.insert", exc)
    with _SOLARVIEW_LOCK:
        path = get_solarview_users_file()
        store = _solarview_store_load(path, "users")
        users = store.setdefault("users", {})
        if username in users:
            raise SolarViewError("USER_EXISTS", status=409)
        users[username] = user
        store["version"] = 1
        store["updatedAt"] = now_text
        _solarview_store_save(path, store)
    _solarview_consent_save(username, terms_agreed_at, marketing_agreed, now_text)
    return dict(user)


def _solarview_touch_login(key, now_text):
    """lastLoginAt 기록(실패해도 로그인 자체는 막지 않는다). 갱신된 사용자 또는 None."""
    if supabase_configured():
        try:
            with _SOLARVIEW_LOCK:
                return _supabase_solarview_user_update(key, {"lastLoginAt": now_text})
        except SupabaseError as exc:
            if not _solarview_missing_table(exc):
                _supabase_log_failure("solarview_users.login_update", exc)
                return None
            _solarview_log_fallback("solarview_users.login_update", exc)
    with _SOLARVIEW_LOCK:
        path = get_solarview_users_file()
        store = _solarview_store_load(path, "users")
        stored = store.get("users", {}).get(key)
        if not isinstance(stored, dict):
            return None
        stored["lastLoginAt"] = now_text
        store["version"] = 1
        store["updatedAt"] = now_text
        _solarview_store_save(path, store)
        return dict(stored)


def _solarview_b64encode(raw_bytes):
    return _account_b64encode(raw_bytes)


def _solarview_b64decode(text):
    return _account_b64decode(text)


def solarview_session_signature(secret, payload_b64):
    message = (SOLARVIEW_SESSION_PREFIX + payload_b64).encode("ascii")
    return hmac.new(str(secret).encode("utf-8"), message, hashlib.sha256).hexdigest()[:SOLARVIEW_SESSION_SIG_LENGTH].upper()


def is_solarview_session_token(token):
    return str(token or "").strip().startswith(SOLARVIEW_SESSION_PREFIX)


def issue_solarview_session(username, secret, days=SOLARVIEW_SESSION_DAYS, now=None):
    """sv_<b64payload>.<sig> 세션 토큰과 만료 시각 문자열을 돌려준다."""
    moment = _as_kst(now)
    expires_moment = moment + timedelta(days=int(days))
    payload = {
        "sub": normalize_account_username(username),
        "iat": int(moment.timestamp()),
        "exp": int(expires_moment.timestamp()),
        "typ": "sv",
    }
    payload_b64 = _solarview_b64encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = solarview_session_signature(secret, payload_b64)
    token = "%s%s.%s" % (SOLARVIEW_SESSION_PREFIX, payload_b64, sig)
    return token, expires_moment.strftime("%Y-%m-%d %H:%M:%S")


def parse_solarview_session(token, secret, now=None):
    """(payload, error_code). 서명·만료가 맞으면 error_code None."""
    text = str(token or "").strip()
    if not text:
        return None, "SESSION_REQUIRED"
    if not text.startswith(SOLARVIEW_SESSION_PREFIX):
        return None, "SESSION_INVALID"
    body_part = text[len(SOLARVIEW_SESSION_PREFIX):]
    if "." not in body_part:
        return None, "SESSION_INVALID"
    payload_b64, sig = body_part.rsplit(".", 1)
    if not payload_b64 or len(sig) != SOLARVIEW_SESSION_SIG_LENGTH:
        return None, "SESSION_INVALID"
    expected = solarview_session_signature(secret, payload_b64)
    if not hmac.compare_digest(sig.upper(), expected):
        return None, "SESSION_INVALID"
    try:
        payload = json.loads(_solarview_b64decode(payload_b64).decode("utf-8"))
    except (ValueError, TypeError, UnicodeError):
        return None, "SESSION_INVALID"
    if not isinstance(payload, dict) or not isinstance(payload.get("sub"), str):
        return None, "SESSION_INVALID"
    if payload.get("typ") != "sv":
        return None, "SESSION_INVALID"
    exp = payload.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        return None, "SESSION_INVALID"
    if _as_kst(now).timestamp() >= float(exp):
        return None, "SESSION_EXPIRED"
    return payload, None


def verify_solarview_session(token, secret=None, now=None):
    """솔라뷰 세션만 확인한다(설계 앱 이용 토큰·acct_ 세션은 거부). (status, payload_or_info, user)"""
    secret = get_token_secret() if secret is None else secret
    if not secret:
        return 503, {
            "ok": False,
            "error": "TOKEN_SECRET_MISSING",
            "message": "TOKEN_SECRET 환경변수가 설정되지 않았습니다.",
        }, None
    payload, error_code = parse_solarview_session(token, secret, now=now)
    if error_code:
        return 401, solarview_error_payload(error_code), None
    username = normalize_account_username(payload.get("sub"))
    user = None
    if is_valid_account_username(username):
        try:
            user = get_solarview_user(username)
        except SolarViewError as exc:
            return exc.status, solarview_error_payload(exc.code), None
    if user is None:
        return 401, solarview_error_payload("SESSION_INVALID"), None
    if not bool(user.get("active", True)):
        return 403, solarview_error_payload("USER_INACTIVE"), user
    info = solarview_public_info(user)
    if info.get("isExpired"):
        expired_payload = solarview_error_payload("SUBSCRIPTION_EXPIRED")
        expired_payload["expiresAt"] = info.get("expiresAt")
        return 403, expired_payload, user
    info["ok"] = True
    info["sessionExpiresAt"] = datetime.fromtimestamp(float(payload["exp"]), KST).strftime("%Y-%m-%d %H:%M:%S")
    return 200, info, user


def solarview_login(username, password, secret):
    """아이디·비밀번호 검증 → sv_ 세션 토큰 발급. 실패 시 SolarViewError."""
    key = normalize_account_username(username)
    user = get_solarview_user(key) if is_valid_account_username(key) else None
    if user is None:
        # 없는 아이디도 비슷한 시간이 걸리도록 더미 해시를 계산한다.
        hash_account_password(str(password or ""))
        raise SolarViewError("INVALID_CREDENTIALS", status=401)
    if not verify_account_password(str(password or ""), user.get("passwordHash")):
        raise SolarViewError("INVALID_CREDENTIALS", status=401)
    if not bool(user.get("active", True)):
        raise SolarViewError("USER_INACTIVE", status=403)
    if solarview_expiry_status(key).get("isExpired"):
        raise SolarViewError("SUBSCRIPTION_EXPIRED", status=403)
    now_text = _account_now_text()
    updated = _solarview_touch_login(key, now_text)
    if isinstance(updated, dict):
        user = updated
    else:
        user = dict(user, lastLoginAt=now_text)
    session_token, session_expires = issue_solarview_session(key, secret)
    info = solarview_public_info(user)
    info["ok"] = True
    info["sessionToken"] = session_token
    info["sessionExpiresAt"] = session_expires
    return info


def solarview_parse_active(value):
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on", "y", "활성"):
        return True
    if text in ("0", "false", "no", "off", "n", "비활성"):
        return False
    raise SolarViewError("INVALID_REQUEST", "active 값은 true 또는 false 여야 합니다.", 400)


def solarview_set_subscription(data, now=None):
    """관리자용 — 솔라뷰 회원 이용 만료일 설정.

    action:
      · extend_year — 현재 만료일이 오늘(KST) 이후면 기존 만료일 + years 년, 만료됐거나 미설정이면 오늘 + years 년
      · set_date    — expiresAt('YYYY-MM-DD')으로 지정
      · clear       — 만료일 해제(무제한)
    돌려주는 값: 회원 레코드(dict).
    """
    data = data if isinstance(data, dict) else {}
    key = normalize_account_username(data.get("username"))
    if not key:
        raise SolarViewError("INVALID_REQUEST", "아이디(username)를 입력해주세요.", 400)
    action = str(data.get("action") or "").strip().lower()
    if action not in ("extend_year", "set_date", "clear"):
        raise SolarViewError("INVALID_REQUEST", "action 은 extend_year · set_date · clear 중 하나여야 합니다.", 400)
    user = get_solarview_user(key)
    if not isinstance(user, dict):
        raise SolarViewError("USER_NOT_FOUND", status=404)
    now_text = _account_now_text(now)
    note = str(data.get("note") or "").strip()[:200] or None
    if action == "clear":
        _solarview_subscription_delete(key, now_text)
        return user
    if action == "set_date":
        expires = solarview_parse_date(data.get("expiresAt"))
    else:
        years_raw = data.get("years", 1)
        if isinstance(years_raw, bool) or not isinstance(years_raw, (int, str)):
            raise SolarViewError("INVALID_REQUEST", "연장 기간(years)은 1년 이상 10년 이하의 정수여야 합니다.", 400)
        try:
            years = int(str(years_raw).strip())
        except ValueError:
            raise SolarViewError("INVALID_REQUEST", "연장 기간(years)은 1년 이상 10년 이하의 정수여야 합니다.", 400) from None
        if years < 1 or years > 10:
            raise SolarViewError("INVALID_REQUEST", "연장 기간(years)은 1년 이상 10년 이하의 정수여야 합니다.", 400)
        today = today_kst(now)
        current_sub = get_solarview_subscription(key)
        current = _solarview_parse_date_value(current_sub.get("expiresAt")) if isinstance(current_sub, dict) else None
        base = current if (current is not None and current >= today) else today
        expires = solarview_add_years(base, years)
    _solarview_subscription_save(key, expires, note, now_text)
    return user


def solarview_set_active(username, active):
    key = normalize_account_username(username)
    if not key:
        raise SolarViewError("INVALID_REQUEST", "아이디(username)를 입력해주세요.", 400)
    now_text = _account_now_text()
    if supabase_configured():
        try:
            with _SOLARVIEW_LOCK:
                current = _supabase_solarview_user_get(key)
                if not isinstance(current, dict):
                    raise SolarViewError("USER_NOT_FOUND", status=404)
                saved = _supabase_solarview_user_update(key, {"active": active, "updatedAt": now_text})
        except SupabaseError as exc:
            if not _solarview_missing_table(exc):
                _supabase_log_failure("solarview_users.update", exc)
                raise SolarViewError("STORAGE_ERROR", status=503) from None
            _solarview_log_fallback("solarview_users.update", exc)
        else:
            merged = dict(current)
            merged["active"] = active
            merged["updatedAt"] = now_text
            return saved if isinstance(saved, dict) else merged
    with _SOLARVIEW_LOCK:
        path = get_solarview_users_file()
        store = _solarview_store_load(path, "users")
        user = store.get("users", {}).get(key)
        if not isinstance(user, dict):
            raise SolarViewError("USER_NOT_FOUND", status=404)
        user["active"] = active
        user["updatedAt"] = now_text
        store["version"] = 1
        store["updatedAt"] = now_text
        _solarview_store_save(path, store)
        return dict(user)


def solarview_admin_user_list():
    """관리자 화면용 회원 목록 — /admin/solarview/list 의 users 배열과 같은 형식.

    비밀번호 해시·세션 토큰은 넣지 않고, 발전소 수·연납 요금·만료일 상태만 덧붙인다.
    """
    users = list_solarview_users()
    counts = solarview_site_counts()
    out = []
    for item in users:
        info = solarview_public_info(item)
        site_count = int(counts.get(info["username"], 0))
        info["siteCount"] = site_count
        # 연납 요금 — 계정 1개 연 50,000원 고정(VAT 별도), 0개소면 0원
        annual_fee = solarview_annual_fee_ex_vat(site_count)
        info["annualFeeExVat"] = annual_fee
        info["annualFeeIncVat"] = solarview_annual_fee_inc_vat(annual_fee)
        out.append(info)
    return out


def solarview_delete_user(username):
    """관리자용 — 솔라뷰 회원 1명과 연관 데이터(발전소·세션·만료일·동의)를 영구 삭제한다.

    · 세션(sv_ 토큰)은 서버에 저장하지 않는 서명 토큰이라, 회원 레코드가 없어지면
      verify_solarview_session 이 즉시 401 SESSION_INVALID 로 차단한다(로그인 세션 무효화).
    · Supabase 를 쓰는 경우 solarview_users · solarview_sites 행을 지우고, 로컬 JSON
      (solarview_users.json · solarview_sites.json · solarview_subscriptions.json ·
      solarview_consents.json)에 남은 같은 회원 항목도 함께 지운다.
    · 다른 회원과 시공사 계정(accounts)에는 손대지 않는다.
    """
    key = normalize_account_username(username)
    if not key:
        raise SolarViewError("INVALID_REQUEST", "아이디(username)를 입력해주세요.", 400)
    user = get_solarview_user(key)
    if not isinstance(user, dict):
        raise SolarViewError("USER_NOT_FOUND", status=404)
    now_text = _account_now_text()
    if supabase_configured():
        try:
            with _SOLARVIEW_LOCK:
                # 발전소 행을 먼저 지우고 회원 행을 지운다 — 중간에 실패해도 회원이 남아 재시도할 수 있다.
                supabase_rest_request("DELETE", "solarview_sites", query="username=%s" % _supabase_eq(key))
                supabase_rest_request("DELETE", "solarview_users", query="username=%s" % _supabase_eq(key))
        except SupabaseError as exc:
            if not _solarview_missing_table(exc):
                _supabase_log_failure("solarview_users.delete", exc)
                raise SolarViewError("STORAGE_ERROR", status=503) from None
            _solarview_log_fallback("solarview_users.delete", exc)
    with _SOLARVIEW_LOCK:
        path = get_solarview_users_file()
        if os.path.exists(path):
            store = _solarview_store_load(path, "users")
            users = store.get("users", {})
            if isinstance(users, dict) and key in users:
                del users[key]
                store["version"] = 1
                store["updatedAt"] = now_text
                _solarview_store_save(path, store)
    _solarview_sites_file_delete(key)
    _solarview_subscription_delete(key, now_text)
    _solarview_consent_delete(key, now_text)
    return key


def _solarview_sites_file_load(key):
    with _SOLARVIEW_LOCK:
        store = _solarview_store_load(get_solarview_sites_file(), "sites")
        sites = store.get("sites", {}).get(key, [])
    return sites if isinstance(sites, list) else []


def _solarview_sites_file_save(key, sites):
    with _SOLARVIEW_LOCK:
        path = get_solarview_sites_file()
        store = _solarview_store_load(path, "sites")
        store.setdefault("sites", {})[key] = sites
        store["version"] = 1
        store["updatedAt"] = now_kst().strftime("%Y-%m-%d %H:%M:%S")
        _solarview_store_save(path, store)


def _solarview_sites_file_delete(key):
    """회원 발전소 목록 1건 삭제(회원 영구 삭제 시 함께 정리) — 없으면 아무 일도 하지 않는다."""
    with _SOLARVIEW_LOCK:
        path = get_solarview_sites_file()
        if not os.path.exists(path):
            return
        store = _solarview_store_load(path, "sites")
        sites = store.get("sites", {})
        if isinstance(sites, dict) and key in sites:
            del sites[key]
            store["version"] = 1
            store["updatedAt"] = now_kst().strftime("%Y-%m-%d %H:%M:%S")
            _solarview_store_save(path, store)


def solarview_sites_list(username):
    key = normalize_account_username(username)
    if supabase_configured():
        try:
            sites = _supabase_solarview_sites_get(key)
        except SupabaseError as exc:
            if not _solarview_missing_table(exc):
                _supabase_log_failure("solarview_sites.get", exc)
                raise SolarViewError("STORAGE_ERROR", status=503) from None
            _solarview_log_fallback("solarview_sites.get", exc)
        else:
            return _inverter_sites_public_list(sites)
    return _inverter_sites_public_list(_solarview_sites_file_load(key))


def solarview_sites_save(username, raw_sites, enforce_limit=True):
    if not isinstance(raw_sites, list):
        raise SolarViewError("INVALID_REQUEST", "sites는 배열이어야 합니다.", 400)
    if enforce_limit and len(raw_sites) > SOLARVIEW_MAX_SITES:
        raise SolarViewError("TOO_MANY_SITES", SOLARVIEW_TOO_MANY_SITES_MESSAGE, 400)
    cleaned = []
    seen_ids = set()
    for raw in raw_sites:
        site = sanitize_inverter_site(raw)
        if site["id"] in seen_ids:
            site["id"] = "site-" + secrets.token_hex(4)
        seen_ids.add(site["id"])
        cleaned.append(site)
    key = normalize_account_username(username)
    if supabase_configured():
        try:
            _supabase_solarview_sites_put(key, cleaned)
        except SupabaseError as exc:
            if not _solarview_missing_table(exc):
                _supabase_log_failure("solarview_sites.save", exc)
                raise SolarViewError("STORAGE_ERROR", status=503) from None
            _solarview_log_fallback("solarview_sites.save", exc)
        else:
            return cleaned
    _solarview_sites_file_save(key, cleaned)
    return cleaned


def solarview_site_upsert(username, raw_site):
    """발전소 1개 추가·수정(id가 있으면 그 항목 교체, 없으면 새로 추가)."""
    if not isinstance(raw_site, dict):
        raise SolarViewError("INVALID_SITE", "발전소 항목이 올바르지 않습니다.", 400)
    key = normalize_account_username(username)
    current = solarview_sites_list(key)
    site = sanitize_inverter_site(raw_site)
    raw_id = str(raw_site.get("id") or "").strip()
    updated = False
    out = []
    for item in current:
        if raw_id and item.get("id") == raw_id:
            merged = dict(item)
            merged.update(site)
            merged["id"] = raw_id
            out.append(merged)
            updated = True
        else:
            out.append(item)
    if not updated:
        out.append(site)
    # 기본 한도(SOLARVIEW_MAX_SITES)는 새 발전소를 더할 때만 본다 —
    # 한도 변경 전에 이미 5개를 넘겨 저장한 계정도 기존 발전소 수정은 계속 할 수 있게 한다.
    if not updated and len(out) > SOLARVIEW_MAX_SITES:
        raise SolarViewError("TOO_MANY_SITES", SOLARVIEW_TOO_MANY_SITES_MESSAGE, 400)
    return solarview_sites_save(key, out, enforce_limit=False)


def solarview_site_delete(username, site_id):
    key = normalize_account_username(username)
    target = str(site_id or "").strip()
    if not target:
        raise SolarViewError("INVALID_REQUEST", "삭제할 발전소 ID(id)를 입력해주세요.", 400)
    current = solarview_sites_list(key)
    remaining = [item for item in current if item.get("id") != target]
    if len(remaining) == len(current):
        raise SolarViewError("SITE_NOT_FOUND", "해당 발전소를 찾을 수 없습니다.", 404)
    # 삭제는 한도 검사 없이 저장한다(기존에 5개를 넘겨 둔 계정도 삭제는 막히지 않는다).
    return solarview_sites_save(key, remaining, enforce_limit=False)


def solarview_site_counts():
    """관리자 화면용 — 사용자별 등록 발전소 수 {username: count}."""
    if supabase_configured():
        try:
            all_sites = _supabase_solarview_sites_all()
        except SupabaseError as exc:
            if not _solarview_missing_table(exc):
                _supabase_log_failure("solarview_sites.list", exc)
                return {}
            _solarview_log_fallback("solarview_sites.list", exc)
        else:
            return {name: len(sites) for name, sites in all_sites.items()}
    with _SOLARVIEW_LOCK:
        store = _solarview_store_load(get_solarview_sites_file(), "sites")
        return {name: len(sites) for name, sites in store.get("sites", {}).items() if isinstance(sites, list)}


# --- 관리자 읽기 전용 발전소 보기 -------------------------------------------
#  관리자 페이지 「☀️ 솔라뷰 회원」의 [발전소 보기] 버튼이 쓰는 조회 전용 도우미.
#  · 회원이 저장한 발전소(solarview_sites)만 대상으로 한다 — 관리자가 임의 호스트를 조회할 수 없다.
#  · 응답에는 WebBox 비밀번호·회원 비밀번호 해시·세션 토큰을 넣지 않는다(비밀번호 보유 여부만 표시).
#  · 실시간 조회는 기존 inverter_query(종류·명령 화이트리스트, SSRF 차단, 20초 캐시)를 그대로 쓴다.
_ADMIN_SITE_PUBLIC_KEYS = ("id", "name", "type", "host", "port", "model", "unitId", "modbusTransport")
_ADMIN_QUERY_OPTION_KEYS = ("command", "args", "group", "year", "month", "day", "proc", "params")


def _admin_solarview_site_public(site):
    """관리자 목록·응답용 발전소 항목 — 비밀번호 필드는 빼고 보유 여부만 담는다."""
    if not isinstance(site, dict):
        return None
    out = {}
    for key in _ADMIN_SITE_PUBLIC_KEYS:
        if key in site:
            out[key] = site.get(key)
    if normalize_inverter_type(site.get("type")) == INVERTER_TYPE_SMA:
        out["hasPassword"] = bool(str(site.get("password") or "").strip())
    return out


def solarview_admin_sites(username):
    """관리자용 — 회원 1명의 저장 발전소 목록(읽기 전용). (회원 공개 정보, 발전소 목록)"""
    key = normalize_account_username(username)
    if not key:
        raise SolarViewError("INVALID_REQUEST", "아이디(username)를 입력해주세요.", 400)
    user = get_solarview_user(key)
    if not isinstance(user, dict):
        raise SolarViewError("USER_NOT_FOUND", status=404)
    raw_sites = solarview_sites_list(key)
    sites = [item for item in (_admin_solarview_site_public(site) for site in raw_sites) if item]
    return solarview_public_info(user), sites


def _admin_solarview_site_public_list(sites):
    """관리자 응답용 발전소 목록 — 비밀번호 원문은 빠지고 SMA 는 hasPassword 만 남는다."""
    return [item for item in (_admin_solarview_site_public(site) for site in (sites or [])) if item]


def _admin_solarview_require_user(username):
    key = normalize_account_username(username)
    if not key:
        raise SolarViewError("INVALID_REQUEST", "아이디(username)를 입력해주세요.", 400)
    user = get_solarview_user(key)
    if not isinstance(user, dict):
        raise SolarViewError("USER_NOT_FOUND", status=404)
    return key, user


def solarview_admin_site_save(username, data):
    """관리자 A/S용 — 회원의 발전소 1개 추가(siteId 없음) 또는 수정(siteId 있음).

    회원 API 와 같은 저장·검증 경로(solarview_site_upsert → sanitize_inverter_site)를 쓴다.
    · 수정 시 SMA WebBox 비밀번호 입력이 비어 있으면 기존에 저장된 비밀번호를 그대로 유지한다.
    · 수정 시 이름·종류·호스트·포트나 Chint Unit ID·전송 방식, REMS 국번 입력이 비어 있으면 기존 값을 유지한다.
    · siteId 가 있는데 그 회원의 발전소에 없으면 404 SITE_NOT_FOUND(새로 추가하지 않는다).
    """
    data = data if isinstance(data, dict) else {}
    key, _user = _admin_solarview_require_user(username)
    raw_site = data.get("site")
    if not isinstance(raw_site, dict):
        raw_site = {}
    site_id = str(data.get("siteId") or data.get("site_id") or "").strip()
    lookup_id = site_id or str(raw_site.get("id") or "").strip()
    current = solarview_sites_list(key)
    existing = None
    if lookup_id:
        for item in current:
            if isinstance(item, dict) and item.get("id") == lookup_id:
                existing = item
                break
    if site_id and existing is None:
        raise SolarViewError("SITE_NOT_FOUND", status=404)
    site = dict(raw_site)
    if site_id:
        site["id"] = site_id
    if existing is not None:
        for field in ("name", "type", "host", "port"):
            if site.get(field) in (None, "") and existing.get(field) not in (None, ""):
                site[field] = existing.get(field)
    itype = normalize_inverter_type(site.get("type"))
    if existing is not None and normalize_inverter_type(existing.get("type")) == itype:
        if itype == INVERTER_TYPE_SMA and not str(site.get("password") or "").strip():
            site["password"] = str(existing.get("password") or "")
        if itype in (INVERTER_TYPE_CHINT, INVERTER_TYPE_REMS) and str(site.get("unitId") or "").strip() == "":
            if existing.get("unitId") not in (None, ""):
                site["unitId"] = existing.get("unitId")
        if itype == INVERTER_TYPE_CHINT and not str(site.get("modbusTransport") or "").strip():
            if existing.get("modbusTransport"):
                site["modbusTransport"] = existing.get("modbusTransport")
    return solarview_site_upsert(key, site)


def solarview_admin_site_delete(username, data):
    """관리자 A/S용 — 회원의 발전소 1개 삭제(siteId 필수 · 없으면 404 SITE_NOT_FOUND)."""
    data = data if isinstance(data, dict) else {}
    key, _user = _admin_solarview_require_user(username)
    site_id = str(data.get("siteId") or data.get("site_id") or "").strip()
    raw_site = data.get("site")
    if not site_id and isinstance(raw_site, dict):
        site_id = str(raw_site.get("id") or "").strip()
    if not site_id:
        raise SolarViewError("INVALID_REQUEST", "삭제할 발전소 ID(siteId)를 입력해주세요.", 400)
    return solarview_site_delete(key, site_id)


def _admin_solarview_find_site(username, data):
    """요청의 siteId(또는 site.id / site 문자열)로 회원의 저장 발전소 1개를 찾는다."""
    site_id = str(data.get("siteId") or data.get("site_id") or "").strip()
    raw_site = data.get("site")
    if not site_id and isinstance(raw_site, dict):
        site_id = str(raw_site.get("id") or raw_site.get("siteId") or "").strip()
    if not site_id and isinstance(raw_site, str):
        site_id = raw_site.strip()
    if not site_id:
        raise SolarViewError("INVALID_REQUEST", "발전소 ID(siteId)를 입력해주세요.", 400)
    for item in solarview_sites_list(username):
        if isinstance(item, dict) and item.get("id") == site_id:
            return item
    raise SolarViewError("SITE_NOT_FOUND", status=404)


def solarview_admin_query(username, data):
    """관리자 읽기 전용 실시간 조회 — 회원이 저장한 발전소만, 기존 inverter_query 재사용."""
    data = data if isinstance(data, dict) else {}
    key = normalize_account_username(username)
    if not key:
        raise SolarViewError("INVALID_REQUEST", "아이디(username)를 입력해주세요.", 400)
    if not isinstance(get_solarview_user(key), dict):
        raise SolarViewError("USER_NOT_FOUND", status=404)
    site = _admin_solarview_find_site(key, data)
    # 조회 대상(종류·주소·포트·비밀번호·국번)은 요청 값이 아니라 저장된 발전소 값만 쓴다.
    payload = {"type": site.get("type"), "host": site.get("host"), "port": site.get("port")}
    for field in ("password", "unitId", "modbusTransport"):
        if site.get(field) not in (None, ""):
            payload[field] = site.get(field)
    # 조회 명령·프로시저 같은 화이트리스트 안의 조회 옵션만 요청에서 받는다.
    for option in _ADMIN_QUERY_OPTION_KEYS:
        if option in data:
            payload[option] = data.get(option)
    if "force" in data:
        payload["force"] = data.get("force")
    itype = normalize_inverter_type(site.get("type"))
    if itype == INVERTER_TYPE_KACO and payload.get("command") is None:
        payload["command"] = 1  # 기본: 상태 조회
    if itype == INVERTER_TYPE_SMA and not str(payload.get("proc") or "").strip():
        payload["proc"] = "GetPlantOverview"
    result = inverter_query(payload)
    out = dict(result)
    out["username"] = key
    out["siteId"] = site.get("id")
    out["siteName"] = site.get("name")
    return out


# ---------------------------------------------------------------------------
# 시장 시세·일사량 중계 (한국전력거래소 SMP·REC 현물시장 · NASA POWER 일사량)
#
#  · GET /api/market/smp-rec     KPX 육지 SMP 평균가(원/kWh) + REC 현물 평균가·종가·거래량(원/REC)
#  · GET /api/market/solar-hours NASA POWER 연평균 수평면 일사량 → 일발전시간(h/일)
#  · 둘 다 표준 라이브러리 urllib 만으로 외부 공개 페이지를 읽고 서버 메모리에 캐시한다
#    (SMP·REC 1시간, NASA 24시간·위경도 0.1° 격자). 인증키 같은 비밀값은 쓰지 않는다.
#  · TOKEN_SECRET 이 설정되어 있으면 다른 보호 API 와 똑같이 이용 토큰(또는 시공사
#    계정 세션)을 확인한다. 관리자 비밀번호는 필요 없다.
#  · 외부 사이트가 응답하지 않을 때 이전 캐시가 있으면 그 값(stale=true)을 돌려주고,
#    캐시도 없으면 502 {ok:false, error:"KPX_UNAVAILABLE"|"NASA_UNAVAILABLE"} 로 안내한다.
# ---------------------------------------------------------------------------

MARKET_SMP_REC_PATH = "/api/market/smp-rec"
MARKET_SOLAR_HOURS_PATH = "/api/market/solar-hours"
MARKET_SMP_REC_PATHS = frozenset({MARKET_SMP_REC_PATH, "/market/smp-rec"})
MARKET_SOLAR_HOURS_PATHS = frozenset({MARKET_SOLAR_HOURS_PATH, "/market/solar-hours"})
NASA_SOLAR_MONTH_KEYS = (
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN",
    "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
)


class MarketDataError(Exception):
    """KPX·NASA 공개 자료 조회·해석 실패."""


_MARKET_CACHE = OrderedDict()  # cache_key -> {"stored": monotonic, "value": dict}
_MARKET_CACHE_LOCK = threading.Lock()


def reset_market_cache():
    """시장 시세·일사량 캐시를 비운다(테스트·재기동용)."""
    with _MARKET_CACHE_LOCK:
        _MARKET_CACHE.clear()


def _market_cache_read(key):
    """캐시 값과 저장 후 경과 시간(초)을 돌려준다. 없으면 None."""
    with _MARKET_CACHE_LOCK:
        entry = _MARKET_CACHE.get(key)
        if entry is None:
            return None
        _MARKET_CACHE.move_to_end(key)
        return dict(entry["value"]), time.monotonic() - float(entry["stored"])


def _market_cache_write(key, value):
    with _MARKET_CACHE_LOCK:
        _MARKET_CACHE[key] = {"stored": time.monotonic(), "value": dict(value)}
        _MARKET_CACHE.move_to_end(key)
        while len(_MARKET_CACHE) > MARKET_CACHE_MAX_ENTRIES:
            _MARKET_CACHE.popitem(last=False)


def _market_fetch_text(url):
    """외부 공개 페이지를 읽어 문자열로 돌려준다(8초 타임아웃 · 최대 1MB)."""
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": MARKET_USER_AGENT,
            "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
            "Accept-Language": "ko-KR,ko;q=0.9,en;q=0.5",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=MARKET_FETCH_TIMEOUT_SEC) as response:
            raw = response.read(MARKET_MAX_RESPONSE_BYTES + 1)
            charset = ""
            try:
                charset = (response.headers.get_content_charset() or "").strip()
            except Exception:  # noqa: BLE001 - 헤더가 없는 응답도 있다
                charset = ""
    except urllib.error.HTTPError as exc:
        raise MarketDataError("HTTP %d" % int(exc.code)) from None
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError, ValueError) as exc:
        raise MarketDataError(_error_text(exc)) from None
    if len(raw) > MARKET_MAX_RESPONSE_BYTES:
        raise MarketDataError("응답이 너무 큽니다.")
    if charset:
        return raw.decode(charset, errors="replace")
    for encoding in ("utf-8", "cp949"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _market_number(raw):
    """HTML 조각·문자열에서 첫 숫자를 꺼낸다(쉼표 제거 · 정수면 int)."""
    text = re.sub(r"<[^>]+>", " ", str(raw or "")).replace(",", "")
    match = re.search(r"-?\d+(?:\.\d+)?", text)
    if not match:
        return None
    value = float(match.group(0))
    return int(value) if value.is_integer() else value


def _market_iso_date(raw):
    """'2026.12.23 (수)' 같은 거래일 표기 → '2026-12-23'."""
    match = re.search(r"(\d{4})\.(\d{1,2})\.(\d{1,2})", str(raw or ""))
    if not match:
        return ""
    return "%04d-%02d-%02d" % (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _market_cell_text(raw):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", str(raw or ""))).strip()


def parse_kpx_smp(html):
    """KPX 육지 SMP 페이지 HTML → {price: 평균, max, min, date}.

    페이지 첫 표의 '<th>거래일</th> ... <th>최대</th> ... <th>최소</th> ... <th>평균</th>'
    한 행에서 거래일과 가중평균 SMP(원/kWh)를 읽는다.
    """
    text = str(html or "")
    row = ""
    for match in re.finditer(r"<tr\b[^>]*>(.*?)</tr>", text, re.S):
        candidate = match.group(1)
        if (
            re.search(r"<th[^>]*>\s*거래일\s*</th>", candidate)
            and re.search(r"<th[^>]*>\s*평균\s*</th>", candidate)
        ):
            row = candidate
            break
    if not row:
        raise MarketDataError("KPX SMP 표에서 거래일·평균 행을 찾지 못했습니다.")

    def cell(label):
        found = re.search(
            r"<th[^>]*>\s*%s\s*</th>\s*<td[^>]*>(.*?)</td>" % label, row, re.S
        )
        return found.group(1) if found else ""

    price = _market_number(cell("평균"))
    date_text = cell("거래일")
    date = _market_iso_date(date_text)
    if price is None or not date:
        raise MarketDataError("KPX SMP 평균가·거래일을 읽지 못했습니다.")
    return {
        "price": price,
        "max": _market_number(cell("최대")),
        "min": _market_number(cell("최소")),
        "date": date,
        "dateText": _market_cell_text(date_text),
        "unit": "원/kWh",
        "source": "한국전력거래소 육지 SMP",
    }


def parse_kpx_rec(html):
    """KPX 오늘의 REC 페이지 HTML → {price: 평균가, close, high, low, volume, date}."""
    text = str(html or "")

    def cell(label):
        found = re.search(
            r"<th[^>]*>\s*%s\s*</th>\s*<td[^>]*>(.*?)</td>" % label, text, re.S
        )
        return found.group(1) if found else ""

    price = _market_number(cell("평균가"))
    date_text = cell("거래일")
    date = _market_iso_date(date_text)
    if price is None or not date:
        raise MarketDataError("KPX REC 평균가·거래일을 읽지 못했습니다.")
    return {
        "price": price,
        "close": _market_number(cell("종가")),
        "high": _market_number(cell("최고가")),
        "low": _market_number(cell("최저가")),
        "volume": _market_number(cell("거래량")),
        "date": date,
        "dateText": _market_cell_text(date_text),
        "unit": "원/REC",
        "source": "한국전력거래소 REC 현물시장",
    }


def parse_nasa_solar(payload):
    """NASA POWER climatology JSON → {psh, dailyHours, monthly}.

    ALLSKY_SFC_SW_DWN ANN = 연평균 수평면 일사량(kWh/㎡·일) = PSH(peak sun hours).
    일발전시간(h/일) = PSH × 경사보정(1.15) × 성능비 PR(0.80).
    """
    if isinstance(payload, (bytes, bytearray)):
        payload = payload.decode("utf-8", errors="replace")
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            raise MarketDataError("NASA POWER 응답이 JSON 이 아닙니다.") from None
    try:
        param = payload["properties"]["parameter"]["ALLSKY_SFC_SW_DWN"]
    except (TypeError, KeyError):
        raise MarketDataError(
            "NASA POWER 응답에서 일사량(ALLSKY_SFC_SW_DWN)을 찾지 못했습니다."
        ) from None
    if not isinstance(param, dict):
        raise MarketDataError("NASA POWER 일사량 값 형식이 올바르지 않습니다.")
    psh = param.get("ANN")
    if isinstance(psh, bool) or not isinstance(psh, (int, float)) or psh <= 0:
        raise MarketDataError("NASA POWER 연평균 일사량(ANN) 값이 없습니다.")
    monthly = {}
    for key in NASA_SOLAR_MONTH_KEYS:
        value = param.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
            monthly[key] = round(float(value), 3)
    return {
        "psh": round(float(psh), 4),
        "dailyHours": round(float(psh) * MARKET_SOLAR_TILT_GAIN * MARKET_SOLAR_PR, 2),
        "monthly": monthly,
    }


def get_market_smp_rec(force=False):
    """KPX SMP·REC 시세를 (HTTP 상태, 응답 dict)로 돌려준다.

    캐시가 1시간 이내면 그대로 쓰고, refresh(force)가 와도 최소 60초 간격으로만 다시 읽는다.
    한쪽만 실패하면 그쪽은 캐시(stale) 또는 생략하고, 둘 다 없을 때만 502.
    """
    items = (
        ("smp", "market:smp", KPX_SMP_URL, parse_kpx_smp),
        ("rec", "market:rec", KPX_REC_URL, parse_kpx_rec),
    )
    result = {}
    errors = {}
    stale_any = False
    for name, cache_key, url, parser in items:
        cached = _market_cache_read(cache_key)
        fresh = cached is not None and cached[1] <= MARKET_SMP_REC_CACHE_TTL_SEC
        may_force = force and (cached is None or cached[1] >= MARKET_MIN_REFRESH_INTERVAL_SEC)
        if fresh and not may_force:
            value = dict(cached[0])
            value["cached"] = True
            value["stale"] = False
            result[name] = value
            continue
        try:
            parsed = parser(_market_fetch_text(url))
            parsed["fetchedAt"] = now_kst().isoformat(timespec="seconds")
            _market_cache_write(cache_key, parsed)
            value = dict(parsed)
            value["cached"] = False
            value["stale"] = False
            result[name] = value
        except MarketDataError as exc:
            if cached is not None:
                value = dict(cached[0])
                value["cached"] = True
                value["stale"] = True
                stale_any = True
                result[name] = value
            else:
                errors[name] = _error_text(exc)
    if not result:
        return 502, {
            "ok": False,
            "error": "KPX_UNAVAILABLE",
            "message": "전력거래소 SMP·REC 시세를 불러오지 못했습니다. 잠시 후 다시 시도해 주세요.",
            "errors": errors,
        }
    payload = {
        "ok": True,
        "smp": result.get("smp"),
        "rec": result.get("rec"),
        "fetchedAt": now_kst().isoformat(timespec="seconds"),
        "stale": stale_any,
    }
    if errors:
        payload["errors"] = errors
    return 200, payload


def get_market_solar_hours(lat, lon, force=False):
    """NASA POWER 연평균 일사량으로 일발전시간(h/일)을 (HTTP 상태, 응답 dict)로 돌려준다."""
    grid_lat = round(float(lat), 1) + 0.0
    grid_lon = round(float(lon), 1) + 0.0
    cache_key = "market:solar:%.1f:%.1f" % (grid_lat, grid_lon)
    cached = _market_cache_read(cache_key)
    fresh = cached is not None and cached[1] <= MARKET_SOLAR_CACHE_TTL_SEC
    may_force = force and (cached is None or cached[1] >= MARKET_MIN_REFRESH_INTERVAL_SEC)
    if fresh and not may_force:
        value = dict(cached[0])
        value["cached"] = True
        value["stale"] = False
        return 200, value
    url = "%s?parameters=ALLSKY_SFC_SW_DWN&community=RE&longitude=%s&latitude=%s&format=JSON" % (
        NASA_POWER_CLIMATOLOGY_URL,
        "%.4f" % float(lon),
        "%.4f" % float(lat),
    )
    try:
        parsed = parse_nasa_solar(_market_fetch_text(url))
    except MarketDataError:
        if cached is not None:
            value = dict(cached[0])
            value["cached"] = True
            value["stale"] = True
            return 200, value
        return 502, {
            "ok": False,
            "error": "NASA_UNAVAILABLE",
            "message": "NASA POWER 일사량을 불러오지 못했습니다. 잠시 후 다시 시도해 주세요.",
        }
    payload = {
        "ok": True,
        "dailyHours": parsed["dailyHours"],
        "psh": parsed["psh"],
        "pr": MARKET_SOLAR_PR,
        "tiltGain": MARKET_SOLAR_TILT_GAIN,
        "formula": (
            "일발전시간(h/일) = NASA POWER 연평균 수평면 일사량 PSH(kWh/㎡·일) "
            "× 경사보정 %.2f(최적 고정경사 약 30~35°) × 성능비 PR %.2f"
            % (MARKET_SOLAR_TILT_GAIN, MARKET_SOLAR_PR)
        ),
        "monthly": parsed["monthly"],
        "lat": float(lat),
        "lon": float(lon),
        "gridLat": grid_lat,
        "gridLon": grid_lon,
        "source": "NASA POWER Climatology (2001-2025, ALLSKY_SFC_SW_DWN ANN)",
        "fetchedAt": now_kst().isoformat(timespec="seconds"),
        "cached": False,
        "stale": False,
    }
    _market_cache_write(cache_key, payload)
    return 200, payload


# ---------------------------------------------------------------------------
# HTTP 핸들러
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# 솔라뷰(SolarView) 전용 반응형 웹 앱 — GET /monitor
#
#  · 외부 CDN·외부 폰트 없이 server.py 가 직접 서빙하는 한국어 단일 HTML/CSS/JS.
#  · 로그인·회원가입 → 내 발전소 목록(추가·수정·삭제, KACO WMS · SMA WebBox ·
#    HD현대 H125 · 금비전자 / REMS) → 실시간 대시보드(KPI·상태·상세요소·고장·raw HEX).
#  · 모든 사용자 데이터는 textContent 로만 출력해 XSS 를 막고, 비밀번호는 저장하지 않는다.
#  · PWA(갤럭시 Android Chrome · 아이폰 iOS Safari 홈 화면 설치): 매니페스트·아이콘 PNG·
#    최소 서비스 워커를 외부 파일 없이 이 파일에 내장해 /monitor/... 경로로 서빙한다.
# ---------------------------------------------------------------------------

# PWA 매니페스트 — 갤럭시(Android Chrome) · 아이폰(iOS Safari) 공용 홈 화면 설치 정보
SOLARVIEW_MANIFEST_JSON = json.dumps(
    {
        "id": "/monitor",
        "name": "솔라뷰 (SolarView)",
        "short_name": "솔라뷰",
        "description": "아인에너지 태양광 발전소 모니터링",
        "lang": "ko",
        "dir": "ltr",
        "start_url": "/monitor",
        "scope": "/monitor",
        "display": "standalone",
        "orientation": "portrait-primary",
        "background_color": SOLARVIEW_PWA_THEME_COLOR,
        "theme_color": SOLARVIEW_PWA_THEME_COLOR,
        "icons": [
            {"src": SOLARVIEW_ICON_192_PATH, "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": SOLARVIEW_ICON_512_PATH, "sizes": "512x512", "type": "image/png", "purpose": "any"},
            {"src": SOLARVIEW_ICON_512_PATH, "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
        ],
    },
    ensure_ascii=False,
    separators=(",", ":"),
)

# PWA 서비스 워커 — 설치 요건만 충족하는 최소 핸들러.
#  · install: skipWaiting() / activate: clients.claim()
#  · fetch: /api/ · /admin · 토큰 · 헬스 요청은 절대 캐시하지 않고 네트워크로 직행한다(respondWith 없음).
#    관리자 활성/비활성·이용 만료일 차단·실시간 발전량이 항상 최신이 되도록 보장한다.
#  · 유일하게 캐시를 쓰는 것은 /monitor 화면 껍데기(네트워크 우선 · 오프라인일 때만 캐시 폴백)뿐이다.
SOLARVIEW_SW_JS = r"""/* 솔라뷰(SolarView) PWA 서비스 워커 — 설치 요건만 충족하는 최소 핸들러 */
'use strict';

var SOLARVIEW_CACHE = 'solarview-shell-v1';
var SOLARVIEW_SHELL_URL = '/monitor';

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(SOLARVIEW_CACHE)
      .then(function (cache) { return cache.add(SOLARVIEW_SHELL_URL); })
      .catch(function () { /* 첫 설치 시 오프라인이면 캐시는 비워 두고 진행 */ })
      .then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys()
      .then(function (keys) {
        return Promise.all(keys.filter(function (key) {
          return key.indexOf('solarview-') === 0 && key !== SOLARVIEW_CACHE;
        }).map(function (key) { return caches.delete(key); }));
      })
      .then(function () { return self.clients.claim(); })
  );
});

self.addEventListener('fetch', function (event) {
  var request = event.request;
  if (request.method !== 'GET') { return; }
  var url;
  try { url = new URL(request.url); } catch (e) { return; }
  if (url.origin !== self.location.origin) { return; }
  var path = url.pathname;

  /* 동적 경로(/api/ · /admin · 인증 · 실시간 조회 · 토큰 · 헬스)는 절대 캐시하지 않는다(네트워크 직행). */
  if (path.indexOf('/api/') === 0 || path.indexOf('/admin') === 0 ||
      path.indexOf('/token') === 0 || path.indexOf('/health') === 0) {
    return;
  }

  /* 솔라뷰 화면(/monitor)만 네트워크 우선으로 열고, 오프라인일 때만 캐시된 껍데기를 보여 준다. */
  if (request.mode === 'navigate' && path === '/monitor') {
    event.respondWith(
      fetch(request).then(function (response) {
        if (response && response.ok && response.type === 'basic') {
          var copy = response.clone();
          caches.open(SOLARVIEW_CACHE).then(function (cache) {
            cache.put(SOLARVIEW_SHELL_URL, copy).catch(function () {});
          });
        }
        return response;
      }).catch(function () {
        return caches.match(SOLARVIEW_SHELL_URL).then(function (cached) {
          if (cached) { return cached; }
          return new Response(
            '<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8">' +
            '<meta name="viewport" content="width=device-width, initial-scale=1"><title>솔라뷰</title></head>' +
            '<body style="background:#08131f;color:#e8f1fb;font-family:sans-serif;text-align:center;padding:48px 16px;">' +
            '<h2>솔라뷰</h2><p>오프라인 상태입니다. 네트워크에 연결된 뒤 다시 시도해주세요.</p></body></html>',
            { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } }
          );
        });
      })
    );
    return;
  }

  /* 그 밖의 요청(아이콘·매니페스트 등)은 브라우저 기본 네트워크 처리를 그대로 둔다. */
});
"""

# 솔라뷰 앱 아이콘 PNG 3종(192×192 · 512×512 · 180×180) — 256색 팔레트 최적화 PNG 를 base64 로 내장.
# 디자인: 진한 네이비 배경 + 따뜻한 앰버/골드 태양 + 상승 발전 그래프(블루 막대 · 골드 추세선).
SOLARVIEW_ICON_192_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAMAAABlApw1AAADAFBMVEX+56D/333+2HH8zWj5yHL2tVvzt1eqtqLzpEHzmjHNmkdimdJHm/JDletCkORAjeGK"
    "gmk/i94+ido9h9c8hNQ7g9E6gc45f805fso6fMU4fMg3e8Y3esU2eMM2d8E1dsA1db00dL00c7t3ZD5fVDxYTzszcrozcbdIT1MycLcyb7UxbrQxbbJTSjZN"
    "SDtKRDVCQjs+Pzs4PkM9PDU6NzAyOkIzNzYwbLAvaKopW5MpS28oQl4hPFgdOVYsNj4iNkoaN1QbNVAYN1gYNlUYNVMzMy4uMjMtLy0nMz0oLjIiM0IfMkUh"
    "MUAiLjkfLj0cNEwZM04ZMksYM04dMkcaMUkaL0YXL0ccLkAZLUIoKyslKiwhKjIdKzkdKDQfJyweJCkcJi8bJjAbIywbIykYLD8ZKjwYKDkYJjYZJjIZJC4V"
    "M1EVMU4UME0VL0kTLksULEYVK0ISLEgRK0YUKUAVKDwRKkQRKUIQKUMQKEETJzsVJjYQJz8RJTsPJz8PJj4PJj0PJT0VIzESJDYPJDkQIzcOJT0OJDsOIzoO"
    "IzkOIzgNIzoZIikYHycVISwWHycUIS0UHykTHigQITMQIDERIC8RHy0SHioOIjcNIjgNITYMITgOITQOIDQMIDQOHzIMHzMMHjIPHi8MHjELHjIUHSUSHScR"
    "HCcQHCgPHCsPGygLHTALHC4MHCwMGysQGiQOGSUNGSUMGSgMGCUNFiALFyMLFSEKGy4KGisKGioHGi8KGSoJGSoJGCgJGCcFGC0JFycJFyYKFyUIFygJFiUK"
    "FiMJFSMIFiUIFiQIFSQIFSMKFiIJFSEIFSIGFScJFCEIFCIIFCEIEyEJFB8IFCAIEx8HFCEHEyEHEyAHEx8DEycJEhsIERoHEh8HEh4HEh0HER4HER0HERwH"
    "EBoGER4GERwGERsGEB0GEBwGEBsGEBoEEB8HDxkGDxsGDxoGDxkGDhkHDxcGDxgGDhgGDhYFDxsFDxgFDhgDDhgFDhcFDhYFDRcDDRkFDRYEDRYFDRUCCxcD"
    "XZgQAAAhgUlEQVR42u3cC1xVVb4H8CMU5akUFZB8oHIAEwVUSAEp0kJUfDVlCHISzBe3HJ3xkailolImouADQfN5VBBB4FCmaWlipfZJx8FUfFxf9/qYUbO4"
    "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"
)
SOLARVIEW_ICON_512_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAADAFBMVEX/56L/3Xf/1Gv/0Wb/z2P91Xr6x2/2tl20u6H0qUjynTbkmDdgnd5Gm/NEletEkeNA"
    "juJiiKc/i90+ido9h9c8hdQ7g9E6gc85gM05fso4fck3e8Y3esU2eMM1d8E1dr81db40dLwzdbtiVTxYTjo/ZY9JSkgzcrozcbgycLcyb7VORzhKQzQ+R1JC"
    "QjpAPjU8OTA2Ozs2NjIxbrQxbbMwbLEwa68tYp4sRmElPVYkOU8ZOVsuNjwkNkgaN1QbNVAYN1gYNlUYNVMyMzAwMC0rMTMmMz8lMDkeMkccMkogMkMeL0Eg"
    "LzwoLCwjKzEeLDkeKTUhJyodJi4cJjEcJCwYM1AaM0saMUcYMEoZL0QZLUAYKz0ZKTkYJzcaJjIbJS4YJDEbIywVM1EVMU4UME0TL0sVLkgSLkoULUcSLEgW"
    "LEMTK0QRK0YUKUAVKDwRKkQRKUIQKUIQKEEUJzoSJjsVJjYQJz8RJTsPJz8PJj4PJj0PJT0VIzISJDUPIzgOJTwOJDsOIzoOIzkOIzgNIzoZISgWICkVICoU"
    "IS4UHykTHigQITMRIC8RHy0SHioOIjcOITYNIjcNITYMITcOITQOIDQMIDQNHzMMHzMMHjILHjMPHi4MHjELHjEUHSUSHCcRHCcQHCgPHCsPGygLHTALHC8L"
    "HC4MGywQGiQOGSUMGigNGSUNGCQNFyELFyQLFSAKGy0KGisKGioIGi4KGSoJGSkJGCgJGCcGGCwKFyYJFycJFyYKFyUHFykJFiUKFiMJFSMIFiUIFiQIFiMI"
    "FSQIFSMKFiIJFSEKFSAIFSIFFSgJFCEIFCIIFCEIEyEJFCAIFCAIEx8HFCEHEyEHEyAHEx8HEx4DEykIEh0HEh8HEh4HEh0HER8HER0HEB0HERwGEh4GER0G"
    "ERwGERoGEBwGEBsGEBoGEBkEEB4HDxoGDxwGDxoHDxkGDxkGDxgGDhkGDhgGDhcFDxsFDxgFDhgEDhgFDhcEDhcGDRgFDRkFDRcGDRYFDRYEDRcEDRUCCxgx"
    "1261AABaYUlEQVR42u3dC3xVxb03/JgEIqQIcgdBrJvXC8khISrhyE1JEAQCSUDkFiDVIgdOEEkAERKuCZdAglzkEhogIEkwm3hBhWoV+9Raj/UB1D6k9vjQ"
    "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"
)
SOLARVIEW_APPLE_TOUCH_ICON_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAMAAAAKE/YAAAADAFBMVEX+6J/+34D/2Gv61Hr6y273uWD0s1bAuIf0pkTznDPdmz9qnMxHnPRElexFkeNBkORA"
    "juJzhY4/i94+its9h9g8hNQ7g9E6gc85f805fso4fco3e8Y3ecQ2eMI1d8E1dsA1db00dLx9aEBiWEBaTzo+aJRPTEEzcrozcbkycLgybrVQSThLRDVASVVE"
    "QztBPzY+OjE3Ozo2NzIxbrMwbLEwaq4uZaMpW5IoS3EpQ14eRHApO0wrNkAhO1UdNlAZOlwZOFgYN1cZNlQ0NC4vMzQuMC0oND0oMDQiM0MeMkcgMUIiLzse"
    "L0AbNU4YNVIbM0oYMk4bMUcYMUobL0MXL0YpLCslKy4hKzQdLDoeKTUiJyoeJi8fJSgdJi4ZLEEaKz0ZKjsZKTgYJjUaJjEZJC4VM1IUME4TL0sVLkgSLksU"
    "LUcSLEgSK0YWLEMTK0QRK0YUKUAVKDwRKkQRKUIQKUMQKEEVJzkSJjsVJTYQJz8RJTsPJz8PJj4PJj0PJT0VIzISIzUPJDkPIzcOJTwOJDsOIzoOIzkOIzgN"
    "IzoaIigXISwWIi0XHycVIS4UICsUHygRITMQIDERIC8RHy0RHisTHigOIjgNIjcMITcPITUNITYOIDQMIDQMHzMMHjIPHi4MHjEVHSQTHCUUGh8SHCYRHCgR"
    "GyUQHCcQGiUOHCwOGygPGiYMGigPGSMNGSUMGCUPFyANFiEKHzQLHTALHC4LGy0KGywGGzILGisKGisKGioKGSoKGSgIGSsLGCYJGCgJGCcJFycJFyYLFyQK"
    "FyUGFyoKFiMJFiQJFSMIFiUIFiQIFiMIFSQIFSMKFiIJFSEIFSIJFCAIFCIIFCEIFCAGFSMKExwIEx8IEh0HEyEHEyAHEx8HEx4HEh8HEh4HEh0HER0HERwH"
    "EBoGEx8GER0GERwGEBwGEBsGEBoGEBkFER4HDxkGDxwGDxoGDxkHDxcGDxgGDhgGDhYFDxoFDhkFDhgFDhcEDhoFDhYGDRYFDRgFDRcFDRYEDRcFDRUEDBc1"
    "HRKNAAAeEUlEQVR42u3cC1hVZboH8C0hKmk5XjO1dG8eNDcJXgADR0tAUbFMREUFRelklqXHEjUVMEdDEUQB7yIIqMgGyQuajpe8YE1qpqHmyRRTO8xUY2Sc"
    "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"
)
SOLARVIEW_PWA_ICONS = {
    SOLARVIEW_ICON_192_PATH: base64.b64decode(SOLARVIEW_ICON_192_B64),
    SOLARVIEW_ICON_512_PATH: base64.b64decode(SOLARVIEW_ICON_512_B64),
    SOLARVIEW_APPLE_TOUCH_ICON_PATH: base64.b64decode(SOLARVIEW_APPLE_TOUCH_ICON_B64),
}

SOLARVIEW_PAGE_HTML = r"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="manifest" href="/monitor/manifest.webmanifest">
<meta name="theme-color" content="#08131f">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="default">
<meta name="apple-mobile-web-app-title" content="솔라뷰">
<link rel="apple-touch-icon" sizes="180x180" href="/monitor/apple-touch-icon.png">
<link rel="icon" type="image/png" sizes="192x192" href="/monitor/icon-192.png">
<title>솔라뷰 (SolarView) — 아인에너지 태양광 모니터링</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #08131f;
    --bg-soft: #0d1d2e;
    --card: #12253a;
    --card-2: #162c44;
    --line: rgba(255, 255, 255, 0.09);
    --line-strong: rgba(255, 255, 255, 0.16);
    --text: #e8f1fb;
    --text-sub: #9fb3c8;
    --text-dim: #7c93a9;
    --accent: #ffc45a;
    --accent-2: #f0a933;
    --blue: #4aa3ff;
    --green: #57d98b;
    --red: #ff7a7a;
    --radius: 16px;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Malgun Gothic", "Apple SD Gothic Neo", "Noto Sans KR", sans-serif;
    background: radial-gradient(1100px 600px at 85% -10%, rgba(74, 163, 255, 0.14), transparent 60%),
                radial-gradient(900px 500px at -10% 110%, rgba(255, 196, 90, 0.10), transparent 55%),
                var(--bg);
    color: var(--text);
    min-height: 100vh;
    -webkit-font-smoothing: antialiased;
  }
  .hidden { display: none !important; }
  button, input, select { font-family: inherit; }
  button { cursor: pointer; }
  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    border: 1px solid var(--line-strong); border-radius: 11px;
    background: var(--card-2); color: var(--text);
    font-size: 14px; font-weight: 700; padding: 10px 14px;
    transition: background 0.15s ease, border-color 0.15s ease, transform 0.05s ease;
  }
  .btn:hover { background: #1d3a59; }
  .btn:active { transform: translateY(1px); }
  .btn:disabled { opacity: 0.55; cursor: default; }
  .btn.primary { background: linear-gradient(135deg, var(--accent), var(--accent-2)); border-color: transparent; color: #1d1503; }
  .btn.primary:hover { filter: brightness(1.06); }
  .btn.ghost { background: transparent; }
  .btn.small { padding: 8px 11px; font-size: 13px; }
  .btn.danger { border-color: rgba(255, 122, 122, 0.45); color: #ffb3b3; background: rgba(255, 122, 122, 0.08); }
  .btn.danger:hover { background: rgba(255, 122, 122, 0.18); }
  .btn.block { width: 100%; }
  .icon-btn { background: transparent; border: none; color: var(--text-sub); font-size: 15px; padding: 5px 7px; border-radius: 8px; line-height: 1; }
  .icon-btn:hover { background: rgba(255, 255, 255, 0.08); color: var(--text); }
  input, select {
    width: 100%; height: 44px; padding: 0 12px; border-radius: 11px;
    border: 1px solid var(--line-strong); background: #0a1929; color: var(--text);
    font-size: 15px; outline: none;
  }
  input:focus, select:focus { border-color: var(--blue); box-shadow: 0 0 0 3px rgba(74, 163, 255, 0.2); }
  label { display: block; font-size: 12.5px; color: var(--text-sub); margin: 12px 0 6px; font-weight: 600; }
  .message { font-size: 13.5px; min-height: 20px; margin-top: 12px; white-space: pre-line; line-height: 1.5; }
  .message.error { color: #ff9c9c; }
  .message.ok { color: #86e3a7; }
  .message.info { color: var(--text-sub); }
  .brand { display: flex; align-items: baseline; gap: 8px; font-weight: 800; letter-spacing: -0.2px; }
  .brand b { font-size: 26px; }
  .brand-sub { font-size: 12px; letter-spacing: 1.5px; text-transform: uppercase; color: var(--accent); font-weight: 700; }
  .brand.small b { font-size: 20px; }

  /* ---------- 로그인 화면 ---------- */
  .auth-view { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 28px 16px; }
  .auth-card {
    width: 100%; max-width: 420px; background: rgba(18, 37, 58, 0.92);
    border: 1px solid var(--line); border-radius: 22px; padding: 28px 24px 22px;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
  }
  .auth-card .brand b { font-size: 30px; }
  .brand-desc { margin: 6px 0 18px; color: var(--text-sub); font-size: 13.5px; }
  .auth-tabs { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; background: #0a1929; border: 1px solid var(--line); border-radius: 12px; padding: 4px; }
  .tab { border: none; border-radius: 9px; background: transparent; color: var(--text-sub); font-size: 14px; font-weight: 700; padding: 9px 0; }
  .tab.active { background: var(--card-2); color: var(--text); box-shadow: 0 4px 10px rgba(0, 0, 0, 0.25); }
  .auth-form .btn { margin-top: 18px; height: 46px; }
  .auth-note { margin: 16px 0 0; font-size: 12px; color: var(--text-dim); line-height: 1.6; }

  /* ---------- 앱 화면 ---------- */
  .topbar {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    padding: 14px 22px; border-bottom: 1px solid var(--line);
    background: rgba(8, 19, 31, 0.86); backdrop-filter: blur(10px);
    position: sticky; top: 0; z-index: 10;
  }
  .topbar-right { display: flex; align-items: center; gap: 10px; }
  .user-label { font-size: 13px; color: var(--text-sub); }
  .layout { display: grid; grid-template-columns: 330px minmax(0, 1fr); gap: 18px; padding: 18px 22px 40px; max-width: 1500px; margin: 0 auto; align-items: start; }
  .sidebar {
    background: rgba(18, 37, 58, 0.72); border: 1px solid var(--line); border-radius: var(--radius);
    padding: 14px; position: sticky; top: 82px; max-height: calc(100vh - 104px); display: flex; flex-direction: column;
  }
  .sidebar-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 10px; }
  .sidebar-head h2 { font-size: 15px; margin: 0; letter-spacing: 0.1px; white-space: nowrap; }
  .sidebar-all-btn { width: 100%; margin-bottom: 10px; justify-content: flex-start; }
  .sidebar-all-btn.active { border-color: var(--accent); background: rgba(255, 196, 90, 0.08); color: var(--accent); }
  .sidebar-all-btn.active:hover { background: rgba(255, 196, 90, 0.14); }
  .site-list { display: flex; flex-direction: column; gap: 8px; overflow-y: auto; padding-right: 2px; min-height: 0; }
  .site-item {
    width: 100%; text-align: left; background: var(--bg-soft); border: 1px solid var(--line);
    border-radius: 13px; padding: 8px 10px 8px 12px; color: var(--text); display: flex; align-items: center; gap: 8px;
    transition: border-color 0.15s ease, background 0.15s ease;
  }
  .site-item:hover { border-color: var(--line-strong); background: #10263c; }
  .site-item.active { border-color: var(--accent); background: rgba(255, 196, 90, 0.08); }
  .site-item-main { flex: 1; min-width: 0; background: transparent; border: none; color: inherit; text-align: left; padding: 3px 0; }
  .site-item-name { font-size: 14px; font-weight: 700; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .site-item-sub { font-size: 11.5px; color: var(--text-dim); margin-top: 3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .site-item-actions { display: flex; gap: 2px; flex: 0 0 auto; }
  .main { min-width: 0; }
  .overview-view { display: block; }
  .empty { color: var(--text-dim); font-size: 13px; line-height: 1.6; padding: 18px 6px; text-align: center; }
  .site-empty { text-align: center; padding: 64px 16px; color: var(--text-sub); }
  .site-empty-icon { font-size: 46px; margin-bottom: 10px; }
  .site-empty h3 { margin: 0 0 8px; font-size: 18px; color: var(--text); }
  .site-empty p { margin: 0 0 16px; font-size: 13.5px; line-height: 1.65; }

  .dashboard { display: flex; flex-direction: column; gap: 14px; }
  .dash-back { display: flex; }
  .back-btn { font-weight: 700; }
  .dash-head { display: flex; align-items: flex-end; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
  .dash-title h2 { margin: 0; font-size: 22px; letter-spacing: -0.2px; }
  .dash-meta { font-size: 12.5px; color: var(--text-dim); margin-top: 5px; display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .badge { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 700; background: rgba(255, 255, 255, 0.08); color: var(--text-sub); }
  .badge.good { background: rgba(87, 217, 139, 0.16); color: #7fe4a6; }
  .badge.warn { background: rgba(255, 196, 90, 0.16); color: var(--accent); }
  .badge.bad { background: rgba(255, 122, 122, 0.18); color: #ff9c9c; }
  .dash-actions { display: flex; align-items: center; gap: 10px; }
  .updated { font-size: 12px; color: var(--text-dim); }

  .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
  .kpi { background: var(--card); border: 1px solid var(--line); border-radius: var(--radius); padding: 15px 16px; box-shadow: 0 10px 26px rgba(0, 0, 0, 0.22); }
  .kpi-label { font-size: 12px; color: var(--text-dim); font-weight: 600; }
  .kpi-value { font-size: 25px; font-weight: 800; margin-top: 6px; line-height: 1.2; letter-spacing: -0.4px; }
  .kpi-value.good { color: #7fe4a6; }
  .kpi-value.warn { color: var(--accent); }
  .kpi-value.bad { color: #ff9c9c; }
  .kpi-sub { font-size: 11.5px; color: var(--text-dim); margin-top: 5px; line-height: 1.45; min-height: 16px; }

  .fault-banner { background: rgba(255, 122, 122, 0.12); border: 1px solid rgba(255, 122, 122, 0.4); color: #ffbcbc; border-radius: 13px; padding: 12px 14px; font-size: 13.5px; line-height: 1.55; font-weight: 600; }
  .fault-banner.warn { background: rgba(255, 196, 90, 0.1); border-color: rgba(255, 196, 90, 0.4); color: #ffe1a8; }

  .panel { background: var(--card); border: 1px solid var(--line); border-radius: var(--radius); padding: 16px; box-shadow: 0 10px 26px rgba(0, 0, 0, 0.22); }
  .panel h3 { margin: 0 0 10px; font-size: 14px; color: #dbe9f8; }
  .panel h3 .hint { font-weight: 400; font-size: 11.5px; color: var(--text-dim); }
  .detail-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 9px; }
  .detail-item { background: var(--bg-soft); border: 1px solid var(--line); border-radius: 11px; padding: 10px 12px; }
  .detail-label { font-size: 11.5px; color: var(--text-dim); }
  .detail-value { font-size: 15px; font-weight: 700; margin-top: 4px; word-break: break-word; }
  .detail-sub { font-size: 11px; color: var(--text-dim); margin-top: 3px; }
  .device-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 10px; }
  .device-card { background: var(--bg-soft); border: 1px solid var(--line); border-radius: 12px; padding: 12px 13px; }
  .device-name { font-size: 13.5px; font-weight: 800; margin-bottom: 8px; display: flex; justify-content: space-between; gap: 8px; align-items: center; }
  .device-row { display: flex; justify-content: space-between; gap: 10px; font-size: 12.5px; padding: 3px 0; border-bottom: 1px dashed rgba(255, 255, 255, 0.06); }
  .device-row:last-child { border-bottom: none; }
  .device-row span:first-child { color: var(--text-dim); }
  .device-row span:last-child { font-weight: 600; text-align: right; }
  .raw-log { margin: 0; background: #071220; border: 1px solid var(--line); border-radius: 11px; padding: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; color: #b9d3ea; white-space: pre-wrap; word-break: break-all; max-height: 260px; overflow: auto; line-height: 1.55; }

  /* ---------- 내 발전소 목록 (상단 헤더 · 개별 발전소 카드 그리드) ---------- */
  .overview-bar { padding: 14px 16px; margin-bottom: 14px; }
  .overview-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
  .overview-head h2 { margin: 0; font-size: 20px; letter-spacing: -0.2px; }
  .overview-status { font-size: 12.5px; color: var(--text-sub); margin-top: 4px; font-weight: 600; }
  .overview-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .overview-bar .message { margin-top: 6px; min-height: 0; }
  .overview-bar .trend-kaco-note { margin-top: 6px; }
  .site-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 14px; }
  .site-card {
    background: var(--card); border: 1px solid var(--line); border-radius: var(--radius); padding: 15px 16px;
    box-shadow: 0 10px 26px rgba(0, 0, 0, 0.22); display: flex; flex-direction: column; gap: 11px; cursor: pointer;
    transition: border-color 0.15s ease, background 0.15s ease, transform 0.05s ease;
  }
  .site-card:hover { border-color: var(--line-strong); background: #142a42; }
  .site-card:active { transform: translateY(1px); }
  .site-card:focus-visible { outline: 2px solid var(--blue); outline-offset: 2px; }
  .site-card.is-loading { opacity: 0.94; }
  .site-card.has-fault { border-color: rgba(255, 122, 122, 0.75); background: rgba(255, 122, 122, 0.08); box-shadow: 0 10px 26px rgba(255, 122, 122, 0.12); }
  .site-card.has-error { border-color: rgba(255, 196, 90, 0.55); background: rgba(255, 196, 90, 0.05); }
  .site-card-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
  .site-card-title { min-width: 0; }
  .site-card-name { font-size: 17px; font-weight: 800; letter-spacing: -0.2px; word-break: break-word; }
  .site-card-sub { font-size: 11.5px; color: var(--text-dim); margin-top: 4px; word-break: break-all; }
  .site-stats { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .badge.gray { background: rgba(159, 179, 200, 0.18); color: #c4d0dd; }
  .site-card-metrics { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; }
  .site-metric { background: var(--bg-soft); border: 1px solid var(--line); border-radius: 11px; padding: 9px 10px; min-width: 0; }
  .site-metric-label { font-size: 11px; color: var(--text-dim); }
  .site-metric-value { font-size: 15px; font-weight: 800; margin-top: 3px; word-break: break-word; }
  .site-card-error { font-size: 12px; color: #ffd38a; line-height: 1.45; word-break: break-word; }
  .site-card.has-fault .site-card-error { color: #ffd6d6; }
  @media (max-width: 480px) {
    .site-grid { grid-template-columns: 1fr; }
    .site-card-metrics { gap: 6px; }
    .site-metric { padding: 8px 8px; }
    .site-metric-value { font-size: 13.5px; }
    .dash-actions { flex-wrap: wrap; }
  }

  /* ---------- 트렌드 카드 (대시보드 상세 수치 바로 위) ---------- */
  .trend-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }
  .trend-head h3 { margin: 0; }
  .trend-sub { font-size: 11.5px; color: var(--text-dim); }
  .trend-controls { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
  .trend-periods { display: inline-flex; gap: 4px; background: #0a1929; border: 1px solid var(--line); border-radius: 11px; padding: 3px; }
  .trend-period { border: none; background: transparent; color: var(--text-sub); font-size: 13px; font-weight: 700; padding: 7px 12px; border-radius: 8px; }
  .trend-period.active { background: linear-gradient(135deg, var(--accent), var(--accent-2)); color: #1d1503; }
  .trend-nav { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .trend-anchor { min-width: 88px; text-align: center; font-size: 13.5px; font-weight: 800; color: var(--text); letter-spacing: -0.1px; }
  .trend-chart-wrap { width: 100%; min-height: 60px; }
  .trend-svg { width: 100%; height: auto; display: block; touch-action: manipulation; }
  .trend-grid-line { stroke: rgba(255, 255, 255, 0.08); stroke-width: 1; }
  .trend-axis-text { fill: var(--text-dim); font-size: 11px; }
  .trend-bar { fill: rgba(255, 196, 90, 0.82); transition: fill 0.12s ease; }
  .trend-bar.active { fill: #ffe1a8; }
  .trend-bar.null-bar { fill: rgba(255, 255, 255, 0.12); }
  .trend-area { fill: rgba(74, 163, 255, 0.14); stroke: none; }
  .trend-line { fill: none; stroke: var(--blue); stroke-width: 2.4; stroke-linejoin: round; stroke-linecap: round; }
  .trend-dot { fill: var(--blue); stroke: #0a1929; stroke-width: 1.5; }
  .trend-dot.active { fill: #ffe1a8; }
  .trend-hit { fill: transparent; cursor: pointer; }
  .trend-tip { font-size: 12.5px; font-weight: 700; color: var(--text); background: #0a1929; border: 1px solid var(--line); border-radius: 9px; padding: 7px 10px; min-height: 32px; margin-top: 4px; line-height: 1.45; }
  .trend-summary { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; margin-top: 10px; }
  .trend-sum-item { background: var(--bg-soft); border: 1px solid var(--line); border-radius: 11px; padding: 9px 11px; min-width: 0; }
  .trend-sum-label { font-size: 11px; color: var(--text-dim); }
  .trend-sum-value { font-size: 15px; font-weight: 800; margin-top: 3px; word-break: break-word; }
  .trend-sum-sub { font-size: 11px; color: var(--text-dim); margin-top: 3px; line-height: 1.4; }
  .trend-table-wrap { margin-top: 10px; }
  .trend-table-wrap summary { cursor: pointer; font-size: 12.5px; color: var(--text-sub); font-weight: 700; padding: 4px 0; }
  .trend-table { width: 100%; border-collapse: collapse; font-size: 12.5px; margin-top: 6px; }
  .trend-table th, .trend-table td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); }
  .trend-table td:last-child, .trend-table th:last-child { text-align: right; }
  .trend-note { margin: 0 0 8px; font-size: 12.5px; color: var(--text-sub); line-height: 1.55; }
  .trend-snapshot-actions { display: flex; justify-content: flex-end; margin-top: 10px; }
  .trend-kaco-note { margin: 8px 0 0; font-size: 11.5px; color: var(--text-dim); line-height: 1.5; }
  @media (max-width: 480px) {
    .trend-summary { gap: 6px; }
    .trend-sum-item { padding: 8px 8px; }
    .trend-sum-value { font-size: 13px; }
    .trend-period { padding: 7px 9px; font-size: 12.5px; }
    .trend-anchor { min-width: 72px; font-size: 12.5px; }
  }

  /* ---------- 회원가입 동의 체크박스 · 약관 전문 모달 ---------- */
  .terms-box { margin-top: 14px; border: 1px solid var(--line); border-radius: 12px; background: #0a1929; padding: 10px 12px; }
  .terms-all { display: flex; align-items: center; gap: 8px; padding: 2px 0 8px; margin: 0 0 6px; border-bottom: 1px solid var(--line); font-size: 14px; font-weight: 800; color: var(--text); cursor: pointer; }
  .terms-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 3px 0; }
  .terms-row label { display: flex; align-items: flex-start; gap: 8px; margin: 0; font-size: 12.5px; font-weight: 600; color: var(--text-sub); line-height: 1.45; cursor: pointer; flex: 1; min-width: 0; }
  .terms-row label b { color: var(--accent); font-weight: 800; }
  .terms-box input[type="checkbox"] { width: 17px; height: 17px; min-width: 17px; margin: 1px 0 0; padding: 0; border: none; background: transparent; box-shadow: none; accent-color: var(--accent); flex: 0 0 auto; }
  .terms-link { background: transparent; border: 1px solid var(--line-strong); color: var(--text-sub); border-radius: 8px; font-size: 11.5px; font-weight: 700; padding: 4px 8px; flex: 0 0 auto; }
  .terms-link:hover { color: var(--text); border-color: var(--accent); }
  .terms-note { margin: -1px 0 6px 25px; font-size: 11.5px; color: var(--text-sub); line-height: 1.45; }
  .terms-hint { font-size: 11.5px; color: var(--text-dim); margin-top: 6px; min-height: 16px; line-height: 1.45; }
  .terms-hint.warn { color: #ffd38a; }
  .terms-doc { font-size: 13px; color: var(--text-sub); line-height: 1.65; max-height: 52vh; overflow-y: auto; }
  .terms-doc h4 { margin: 0 0 10px; font-size: 14.5px; color: var(--text); }
  .terms-doc p { margin: 0 0 9px; }

  /* ---------- PWA 설치 안내 배너(갤럭시 Chrome · 아이폰 Safari) ---------- */
  .install-banner {
    position: fixed; left: 50%; bottom: calc(14px + env(safe-area-inset-bottom, 0px)); transform: translateX(-50%);
    display: flex; align-items: center; gap: 10px;
    width: min(460px, calc(100vw - 24px)); padding: 9px 10px 9px 12px;
    background: rgba(18, 37, 58, 0.97); border: 1px solid var(--line-strong); border-radius: 14px;
    box-shadow: 0 14px 36px rgba(0, 0, 0, 0.5); z-index: 40;
  }
  .install-banner-icon { width: 36px; height: 36px; border-radius: 9px; flex: 0 0 auto; display: block; }
  .install-banner-text { flex: 1; min-width: 0; font-size: 13px; font-weight: 700; line-height: 1.4; color: var(--text); }
  .install-banner .btn { flex: 0 0 auto; white-space: nowrap; }
  .install-banner-close { flex: 0 0 auto; font-size: 14px; }

  /* ---------- 모달 ---------- */
  .modal { position: fixed; inset: 0; background: rgba(2, 8, 15, 0.7); display: flex; align-items: center; justify-content: center; padding: 18px; z-index: 50; }
  .modal-card { width: 100%; max-width: 480px; max-height: 92vh; overflow-y: auto; background: #12253a; border: 1px solid var(--line-strong); border-radius: 20px; padding: 20px 20px 18px; box-shadow: 0 30px 70px rgba(0, 0, 0, 0.55); }
  .modal-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 4px; }
  .modal-head h3 { margin: 0; font-size: 18px; }
  .form-row { display: flex; gap: 10px; }
  .form-row .grow { flex: 1; min-width: 0; }
  .form-row .port { width: 110px; flex: 0 0 auto; }
  .modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 18px; }
  .field.hidden { display: none; }

  @media (max-width: 980px) {
    .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  @media (max-width: 860px) {
    .topbar { padding: 12px 14px; }
    .layout { grid-template-columns: 1fr; padding: 14px 14px 34px; gap: 14px; }
    .sidebar { position: static; max-height: none; }
    .site-list { flex-direction: row; overflow-x: auto; overflow-y: visible; padding-bottom: 4px; }
    .site-item { min-width: 220px; flex: 0 0 auto; }
    .site-grid { grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 12px; }
    .dash-head { align-items: flex-start; }
    .dash-actions { width: 100%; justify-content: space-between; }
    .kpi-value { font-size: 21px; }
    .user-label { max-width: 110px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  }
  @media (max-width: 600px) {
    .site-grid { grid-template-columns: 1fr; }
  }
  @media (max-width: 480px) {
    .kpi-grid { grid-template-columns: 1fr 1fr; gap: 9px; }
    .kpi { padding: 12px 13px; }
    .kpi-value { font-size: 19px; }
    .form-row { flex-direction: column; }
    .form-row .port { width: 100%; }
  }
</style>
</head>
<body>
<div id="authView" class="auth-view">
  <div class="auth-card">
    <div class="brand"><b>☀️ 솔라뷰</b><span class="brand-sub">SolarView</span></div>
    <p class="brand-desc">아인에너지 태양광 모니터링</p>
    <div class="auth-tabs">
      <button type="button" id="tabLogin" class="tab active">로그인</button>
      <button type="button" id="tabSignup" class="tab">회원가입</button>
    </div>
    <form id="loginForm" class="auth-form" autocomplete="on">
      <label for="loginUsername">아이디</label>
      <input id="loginUsername" name="username" autocomplete="username" placeholder="영문 소문자·숫자 3~32자" autocapitalize="none">
      <label for="loginPassword">비밀번호</label>
      <input id="loginPassword" name="password" type="password" autocomplete="current-password" placeholder="비밀번호">
      <button type="submit" id="loginButton" class="btn primary block">로그인</button>
    </form>
    <form id="signupForm" class="auth-form hidden" autocomplete="off">
      <label for="signupUsername">아이디</label>
      <input id="signupUsername" name="username" autocomplete="username" placeholder="영문 소문자·숫자·_·-·. 3~32자" autocapitalize="none">
      <label for="signupName">이름</label>
      <input id="signupName" name="name" placeholder="예: 홍길동" maxlength="60">
      <label for="signupPhone">연락처 (선택)</label>
      <input id="signupPhone" name="phone" placeholder="예: 010-1234-5678" maxlength="30" inputmode="tel">
      <label for="signupPassword">비밀번호</label>
      <input id="signupPassword" name="password" type="password" autocomplete="new-password" placeholder="6자 이상">
      <label for="signupPassword2">비밀번호 확인</label>
      <input id="signupPassword2" name="password2" type="password" autocomplete="new-password" placeholder="비밀번호 다시 입력">
      <div id="signupTermsBox" class="terms-box">
        <label class="terms-all"><input type="checkbox" id="termsAll"><span>전체 동의</span></label>
        <div class="terms-row">
          <label><input type="checkbox" id="termsService" class="terms-required"><span><b>[필수]</b> 이용약관 및 서비스 면책 동의</span></label>
          <button type="button" class="terms-link" data-terms="service">전문 보기</button>
        </div>
        <div class="terms-note">현장 인터넷 회선·공유기·중계기 장애 또는 정전으로 인한 데이터 미수신·지연은 면책, 현장 장비 점검·수리·교체는 별도 유상 서비스입니다.</div>
        <div class="terms-note">직접 연결이 어려운 경우 초기 방문 세팅·연동 출장: 10만 원 (VAT 별도, 인근 기준 · 원거리 및 장비 납품 별도)</div>
        <div class="terms-row">
          <label><input type="checkbox" id="termsPrivacy" class="terms-required"><span><b>[필수]</b> 개인정보 수집·이용 동의</span></label>
          <button type="button" class="terms-link" data-terms="privacy">전문 보기</button>
        </div>
        <div class="terms-row">
          <label><input type="checkbox" id="termsAccess" class="terms-required"><span><b>[필수]</b> 발전소 접속 허용 및 관리자 A/S 열람 동의</span></label>
          <button type="button" class="terms-link" data-terms="access">전문 보기</button>
        </div>
        <div class="terms-row">
          <label><input type="checkbox" id="termsMarketing"><span><b>[선택]</b> 고장·업데이트 안내 수신 동의</span></label>
        </div>
        <div id="signupTermsHint" class="terms-hint warn">필수 동의 항목 3개를 모두 체크해야 가입할 수 있습니다.</div>
      </div>
      <button type="submit" id="signupButton" class="btn primary block" disabled>회원가입</button>
    </form>
    <div id="authMessage" class="message"></div>
    <p class="auth-note">솔라뷰 웹과 모바일 앱에서 같은 계정으로 로그인합니다.<br>설계 앱(솔라디자인솔루션) 계정과는 별도로 관리됩니다.</p>
  </div>
</div>

<div id="appView" class="app-view hidden">
  <header class="topbar">
    <div class="brand small"><b>☀️ 솔라뷰</b><span class="brand-sub">SolarView</span></div>
    <div class="topbar-right">
      <span id="userExpiry" class="user-label"></span>
      <span id="userLabel" class="user-label"></span>
      <button type="button" id="logoutButton" class="btn ghost small">로그아웃</button>
    </div>
  </header>
  <div class="layout">
    <aside class="sidebar" aria-label="내 발전소 목록 사이드바">
      <div class="sidebar-head">
        <h2>내 발전소 목록</h2>
        <button type="button" id="addSiteButton" class="btn primary small">+ 발전소 추가</button>
      </div>
      <button type="button" id="sidebarOverviewButton" class="btn small ghost sidebar-all-btn active" aria-current="page">전체 발전소 보기</button>
      <nav id="siteList" class="site-list" aria-label="발전소 목록"></nav>
      <div id="sidebarEmpty" class="empty hidden">등록된 발전소가 없습니다.<br>발전소를 추가해 실시간 모니터링을 시작하세요.</div>
    </aside>
    <main class="main">
    <section id="overviewView" class="overview-view">
      <section id="overviewBar" class="panel overview-bar" aria-label="전체 발전소 현황">
        <div class="overview-head">
          <div>
            <h2>전체 발전소 현황</h2>
            <div id="overviewStatus" class="overview-status">—</div>
          </div>
          <div class="overview-actions">
            <button type="button" id="overviewRefresh" class="btn small">전체 상태 새로고침</button>
          </div>
        </div>
        <div id="overviewMessage" class="message"></div>
        <p class="trend-kaco-note">등록된 모든 발전소를 한 번에 조회합니다(동시 3개소 · 20초 캐시). 「전체 상태 새로고침」은 캐시를 건너뛰고 다시 조회합니다.</p>
      </section>
      <div id="siteOverviewGrid" class="site-grid"></div>
      <div id="siteEmpty" class="site-empty hidden">
        <div class="site-empty-icon">☀️</div>
        <h3>등록된 발전소가 없습니다</h3>
        <p>발전소를 추가하면 발전소별 실시간 발전 현황을 볼 수 있습니다.</p>
        <button type="button" id="emptyAddSiteButton" class="btn primary">+ 발전소 추가</button>
      </div>
    </section>
    <section id="dashboard" class="dashboard hidden">
      <div class="dash-back">
        <button type="button" id="backToListButton" class="btn small ghost back-btn">← 전체 발전소 목록</button>
      </div>
      <div class="dash-head">
        <div class="dash-title">
          <h2 id="dashSiteName"></h2>
          <div class="dash-meta"><span id="dashSiteType" class="badge"></span><span id="dashSiteMeta"></span></div>
        </div>
        <div class="dash-actions">
          <span id="dashUpdated" class="updated"></span>
          <button type="button" id="dashSiteEditButton" class="btn small">✎ 수정</button>
          <button type="button" id="refreshButton" class="btn primary">↻ 새로고침</button>
        </div>
      </div>
        <div id="dashMessage" class="message"></div>
        <div class="kpi-grid">
          <div class="kpi"><div class="kpi-label">현재 출력</div><div class="kpi-value" id="kpiPower">—</div><div class="kpi-sub" id="kpiPowerSub"></div></div>
          <div class="kpi"><div class="kpi-label">금일 발전량</div><div class="kpi-value" id="kpiToday">—</div><div class="kpi-sub" id="kpiTodaySub"></div></div>
          <div class="kpi"><div class="kpi-label">누적 발전량</div><div class="kpi-value" id="kpiTotal">—</div><div class="kpi-sub" id="kpiTotalSub"></div></div>
          <div class="kpi"><div class="kpi-label">상태</div><div class="kpi-value" id="kpiStatus">—</div><div class="kpi-sub" id="kpiStatusSub"></div></div>
        </div>
        <div id="faultBanner" class="fault-banner hidden"></div>
        <section id="trendPanel" class="panel trend-panel" aria-label="트렌드">
          <div class="trend-head">
            <h3>📈 트렌드</h3>
            <span id="trendSub" class="trend-sub"></span>
          </div>
          <div id="trendKaco">
            <div class="trend-controls">
              <div id="trendPeriods" class="trend-periods" role="group" aria-label="트렌드 기간 선택">
                <button type="button" class="trend-period" data-period="hour" aria-pressed="false">시간별</button>
                <button type="button" class="trend-period" data-period="day" aria-pressed="false">일별</button>
                <button type="button" class="trend-period" data-period="month" aria-pressed="false">월별</button>
                <button type="button" class="trend-period" data-period="year" aria-pressed="false">연별</button>
              </div>
              <div class="trend-nav">
                <button type="button" id="trendPrev" class="btn small ghost" aria-label="이전 기간">◀</button>
                <span id="trendAnchor" class="trend-anchor"></span>
                <button type="button" id="trendNext" class="btn small ghost" aria-label="다음 기간">▶</button>
                <button type="button" id="trendRefresh" class="btn small">↻ 새로고침</button>
              </div>
            </div>
            <div id="trendMessage" class="message"></div>
            <div id="trendChartWrap" class="trend-chart-wrap"></div>
            <div id="trendTip" class="trend-tip">—</div>
            <div id="trendSummary" class="trend-summary"></div>
            <details id="trendTableWrap" class="trend-table-wrap">
              <summary>수치 표 보기</summary>
              <div id="trendTable"></div>
            </details>
            <p class="trend-kaco-note">KACO WMS 인버터 SD카드 통계 조회(코드 27 일 상세 · 28 일 합계 · 29 월 합계) 기준입니다. 연별 합계는 월 합계 12개를 더해 계산하며, 값이 없는 기간은 인버터에 자료가 없는 것입니다.</p>
          </div>
          <div id="trendSnapshot" class="hidden">
            <p id="trendSnapshotNote" class="trend-note"></p>
            <div id="trendSnapshotChart" class="trend-chart-wrap"></div>
            <div id="trendSnapshotTip" class="trend-tip">—</div>
            <div id="trendSnapshotSummary" class="trend-summary"></div>
            <div class="trend-snapshot-actions">
              <button type="button" id="trendSnapshotClear" class="btn small danger">기록 초기화</button>
            </div>
          </div>
        </section>
        <div id="detailArea" class="detail-area"></div>
        <div class="panel raw-panel">
          <h3>진단 · raw HEX 로그</h3>
          <pre id="rawLog" class="raw-log">—</pre>
        </div>
      </section>
    </main>
  </div>
</div>

<div id="installBanner" class="install-banner hidden" role="region" aria-label="앱 설치 안내">
  <img class="install-banner-icon" src="/monitor/icon-192.png" alt="" width="36" height="36">
  <div id="installBannerText" class="install-banner-text">솔라뷰를 홈 화면에 추가해 앱처럼 사용하세요.</div>
  <button type="button" id="installBannerAction" class="btn primary small hidden">앱으로 설치</button>
  <button type="button" id="installBannerClose" class="icon-btn install-banner-close" aria-label="설치 안내 닫기">✕</button>
</div>

<div id="siteModal" class="modal hidden" role="dialog" aria-modal="true" aria-labelledby="siteModalTitle">
  <div class="modal-card">
    <div class="modal-head">
      <h3 id="siteModalTitle">발전소 추가</h3>
      <button type="button" id="siteModalClose" class="icon-btn" aria-label="닫기">✕</button>
    </div>
    <form id="siteForm" autocomplete="off">
      <label for="siteName">발전소 이름</label>
      <input id="siteName" placeholder="예: 봉암태양광" maxlength="60">
      <label for="siteType">인버터 종류</label>
      <select id="siteType">
        <option value="kaco_wms">KACO WMS</option>
        <option value="sma_webbox">SMA WebBox</option>
        <option value="hyundaiChint">HD현대 H125 (Chint CPS)</option>
        <option value="rems">금비전자 / REMS</option>
      </select>
      <div class="form-row">
        <div class="grow">
          <label for="siteHost">호스트 (DDNS 또는 공인 IP)</label>
          <input id="siteHost" placeholder="예: myhome.iptime.org" autocapitalize="none">
        </div>
        <div class="port">
          <label for="sitePort">포트</label>
          <input id="sitePort" inputmode="numeric" placeholder="자동">
        </div>
      </div>
      <div id="fieldSmaPassword" class="field hidden">
        <label for="sitePassword">WebBox 비밀번호 (선택)</label>
        <input id="sitePassword" type="password" autocomplete="new-password" placeholder="비밀번호">
      </div>
      <div id="fieldChint" class="hidden">
        <div class="form-row">
          <div class="grow">
            <label for="siteUnitIdChint">Unit ID (1~247)</label>
            <input id="siteUnitIdChint" inputmode="numeric" placeholder="기본 1">
          </div>
          <div class="grow">
            <label for="siteTransport">전송 방식</label>
            <select id="siteTransport">
              <option value="rtuOverTcp">RTU over TCP</option>
              <option value="modbusTcp">Modbus TCP</option>
            </select>
          </div>
        </div>
        <label for="siteModel">모델 메모 (선택)</label>
        <input id="siteModel" placeholder="예: HD현대 H125 (HPC-125HL-V2-OU)" maxlength="60">
      </div>
      <div id="fieldRems" class="field hidden">
        <label for="siteUnitIdRems">국번 (Station ID, 1~255)</label>
        <input id="siteUnitIdRems" inputmode="numeric" placeholder="기본 1">
      </div>
      <div id="siteFormMessage" class="message"></div>
      <div class="modal-actions">
        <button type="button" id="siteCancelButton" class="btn ghost">취소</button>
        <button type="submit" id="siteSaveButton" class="btn primary">저장</button>
      </div>
    </form>
  </div>
</div>

<div id="termsModal" class="modal hidden" role="dialog" aria-modal="true" aria-labelledby="termsModalTitle">
  <div class="modal-card">
    <div class="modal-head">
      <h3 id="termsModalTitle">약관 전문</h3>
      <button type="button" id="termsModalClose" class="icon-btn" aria-label="닫기">✕</button>
    </div>
    <div id="termsModalBody" class="terms-doc"></div>
    <div class="modal-actions">
      <button type="button" id="termsModalOk" class="btn primary">확인</button>
    </div>
  </div>
</div>

<script>
(function () {
  'use strict';

  var TOKEN_KEY = 'solarview_session_v1';
  var REMS_DAILY_KEY = 'solarview_rems_daily_v1';
  var TREND_SNAPSHOT_KEY = 'solarview_trend_snapshots_v1';
  var TREND_SNAPSHOT_MIN_INTERVAL_MS = 60000;
  var TREND_SNAPSHOT_MAX = 200;
  var TREND_KACO_GROUP = 1; /* KACO 통계 group 1 = PV Power */
  var TREND_YEAR_WINDOW = 5;
  var TREND_MIN_YEAR = 2015;
  var SVG_NS = 'http' + ':' + '//www.w3.org/2000/svg';
  var TREND_PERIOD_LABELS = { hour: '시간별', day: '일별', month: '월별', year: '연별' };
  /* 솔라뷰 발전소 기본 등록 한도(서버 SOLARVIEW_MAX_SITES 와 같은 값·문구) */
  var SOLARVIEW_MAX_SITES = 5;
  var SOLARVIEW_MAX_SITES_MESSAGE = '기본 한도(5개)를 초과했습니다. 6개 이상 다개소·대행 관리는 아인에너지로 문의해 주세요.';
  var TERMS_DOCS = {
    service: {
      title: '이용약관 및 서비스 면책 동의',
      paragraphs: [
        '솔라뷰는 아인에너지가 운영하는 태양광 발전소 모니터링 참고 도구입니다.',
        '화면에 표시되는 출력·발전량·상태 값은 회원이 등록한 인버터와 통신 중계기를 통해 수신한 참고용 데이터이며, 계량기 검침·한전 정산·발전사업 수익 정산의 공식 근거가 아닙니다.',
        '솔라뷰는 KACO·SMA·HD현대(Chint)·금비전자 등 인버터 제조사의 공식 모니터링 서비스가 아니며, 제조사와 제휴·보증 관계가 없습니다.',
        '통신 두절, 인버터 고장, DDNS·네트워크 장애, 서버 점검 등으로 데이터가 누락·지연·부정확할 수 있으며, 이로 인한 손해에 대해 아인에너지는 책임을 지지 않습니다.',
        '[현장 통신장비 면책·유상 처리] 현장 인터넷 회선·공유기·중계기 장애 또는 정전으로 인한 데이터 미수신·지연은 서비스 면책 대상이며, 현장 장비 점검·수리·교체는 별도 유상 서비스로 처리됩니다. (아인에너지가 직접 납품한 정식수입 중계기의 보증은 개별 판매 조건을 따릅니다.)',
        '[초기 방문 세팅·연동 출장] 직접 연결이 어려운 경우 초기 방문 세팅·연동 출장은 10만 원(부가세 별도, 인근 기준)이며, 원거리 출장 및 중계기·공유기 등 장비 납품·교체는 별도 협의합니다.',
        '회원은 등록한 발전소의 접속 정보를 적법하게 관리할 책임이 있으며, 서비스는 사전 고지 없이 변경·중단될 수 있습니다.',
        '[이용요금·사업주 기준] 연납 이용요금은 계정 1개당 연 50,000원(부가세 별도)으로 동일 사업주 소유 발전소는 기본 5개소까지 등록할 수 있습니다. 6개소 이상 다개소 및 안전관리자·시공사 등 타인 소유 발전소 대행 관리는 아인에너지로 별도 문의해 주세요.',
        '[환불 안내] 서비스 이용 개시 전에는 결제금액 전액을 환불합니다. 이용 개시 후 해당 이용 월의 요금은 원칙적으로 환불되지 않으며(일할 계산 없음), 연간 이용권 중도 해지 시 이용 개월 수에 해당하는 월 정가(월 5,000원, 부가세 별도 기준)를 차감한 잔액을 환불합니다.'
      ]
    },
    privacy: {
      title: '개인정보 수집·이용 동의',
      paragraphs: [
        '수집 항목: 아이디, 이름, 연락처(선택), 발전소 접속정보(호스트·포트·국번, SMA WebBox 비밀번호 포함)',
        '수집·이용 목적: 회원 관리, 태양광 발전소 모니터링 서비스 제공, 장애 대응 및 고객 지원',
        '보유 기간: 회원 탈퇴 시까지',
        '책임자: 아인에너지 임대규',
        '동의를 거부할 수 있으나, 필수 항목에 동의하지 않으면 회원가입과 서비스 이용이 제한됩니다.'
      ]
    },
    access: {
      title: '발전소 접속 허용 및 관리자 A/S 열람 동의',
      paragraphs: [
        '회원이 등록한 인버터·중계기의 주소(DDNS·IP)와 포트에 솔라뷰 중계서버가 접속해 상태·발전량·통계를 조회(읽기 전용)하는 것을 허용합니다.',
        '장애·고객 지원(A/S) 목적을 위해 관리자가 회원의 발전소 목록과 조회 값을 읽기 전용으로 열람할 수 있습니다.',
        '관리자는 발전소 정보를 수정·삭제할 수 없으며, 상대 제어(쓰기) 명령은 사용하지 않습니다.'
      ]
    }
  };
  var TYPE_LABELS = {
    kaco_wms: 'KACO WMS',
    sma_webbox: 'SMA WebBox',
    hyundaiChint: 'HD현대 H125',
    rems: '금비전자 / REMS'
  };
  var TYPE_DEFAULT_PORT = { kaco_wms: 81, sma_webbox: 80, hyundaiChint: 502, rems: 8234 };

  var state = {
    token: '',
    user: null,
    sites: [],
    activeSiteId: '',
    editingSiteId: '',
    loading: false,
    requestSeq: 0,
    modalTypePrev: 'kaco_wms'
  };

  /* 트렌드 카드 상태 (KACO 통계 기간·기준일, 조회 세대 번호로 오래된 응답 무시) */
  var trend = {
    period: 'hour',
    anchor: null,
    seq: 0,
    loading: false,
    data: null
  };

  /* 내 발전소 전체 요약 상태 (발전소 id별 최신 요약·조회 세대 번호) */
  var siteSummaries = {};
  var overview = { seq: 0, loading: false };

  function $(id) { return document.getElementById(id); }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) { node.removeChild(node.firstChild); }
  }

  function show(node, visible) {
    if (!node) { return; }
    if (visible) { node.classList.remove('hidden'); } else { node.classList.add('hidden'); }
  }

  function setMessage(node, text, kind) {
    if (!node) { return; }
    node.textContent = text || '';
    node.className = 'message' + (kind ? ' ' + kind : '');
  }

  function isNum(v) { return v !== null && v !== undefined && v !== '' && isFinite(Number(v)); }

  function fmt(v, digits) {
    if (!isNum(v)) { return '—'; }
    var d = (digits === undefined) ? 1 : digits;
    return Number(v).toLocaleString('ko-KR', { minimumFractionDigits: d, maximumFractionDigits: d });
  }

  function fmtKwh(kwh, digits) {
    if (!isNum(kwh)) { return '— kWh'; }
    var d = (digits === undefined) ? 1 : digits;
    if (Number(kwh) >= 1000) { return fmt(Number(kwh) / 1000, Math.max(d, 1)) + ' MWh'; }
    return fmt(kwh, d) + ' kWh';
  }

  function kstDateString() {
    var now = new Date();
    var kst = new Date(now.getTime() + (9 * 60 * 60 * 1000));
    return kst.toISOString().slice(0, 10);
  }

  function kstTimeString() {
    var now = new Date();
    var kst = new Date(now.getTime() + (9 * 60 * 60 * 1000));
    return kst.toISOString().slice(11, 19);
  }

  /* ---------------------------- API ---------------------------- */

  function ApiError(status, code, message) {
    this.status = status;
    this.code = code;
    this.message = message;
  }

  async function api(path, options) {
    options = options || {};
    var headers = { 'Accept': 'application/json' };
    if (options.body !== undefined) { headers['Content-Type'] = 'application/json'; }
    if (state.token) { headers['X-App-Token'] = state.token; }
    var response;
    try {
      response = await fetch(path, {
        method: options.method || 'GET',
        headers: headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        cache: 'no-store'
      });
    } catch (e) {
      throw new ApiError(0, 'NETWORK', '서버에 연결하지 못했습니다. 잠시 후 다시 시도해주세요.');
    }
    var data = {};
    try { data = await response.json(); } catch (e) { data = {}; }
    if (!response.ok || data.ok === false) {
      var code = data.error || ('HTTP_' + response.status);
      var message = data.message || ('요청을 처리하지 못했습니다 (' + response.status + ')');
      var err = new ApiError(response.status, code, message);
      if (state.token && (response.status === 401 || (response.status === 403 && (code === 'USER_INACTIVE' || code === 'SUBSCRIPTION_EXPIRED')))) {
        handleSessionInvalid(message);
      }
      throw err;
    }
    return data;
  }

  /* ---------------------------- 인증 ---------------------------- */

  function saveToken(token) {
    state.token = token || '';
    try {
      if (token) { localStorage.setItem(TOKEN_KEY, token); } else { localStorage.removeItem(TOKEN_KEY); }
    } catch (e) { /* 저장소 사용 불가 시 메모리에만 유지 */ }
  }

  function loadToken() {
    try { return localStorage.getItem(TOKEN_KEY) || ''; } catch (e) { return ''; }
  }

  function showAuth(message, kind) {
    show($('appView'), false);
    show($('authView'), true);
    setMessage($('authMessage'), message || '', kind || '');
  }

  function showApp() {
    show($('authView'), false);
    show($('appView'), true);
    var label = (state.user && state.user.displayName) ? state.user.displayName : '';
    if (state.user && state.user.username) {
      label += (label ? ' (' + state.user.username + ')' : state.user.username);
    }
    $('userLabel').textContent = label;
    // 이용 만료일(연납 구독) — 설정된 회원만 상단 계정 표시줄에 작게 표시(미설정=무제한이면 표시 안 함)
    var expiryEl = $('userExpiry');
    var expiryText = '';
    if (state.user && state.user.expiresAt) {
      expiryText = '만료일: ' + state.user.expiresAt;
      if (state.user.isExpired) {
        expiryText += ' (만료)';
      } else if (state.user.daysLeft != null) {
        expiryText += ' (D-' + state.user.daysLeft + ')';
      }
    }
    expiryEl.textContent = expiryText;
    expiryEl.style.display = expiryText ? '' : 'none';
  }

  function handleSessionInvalid(message) {
    saveToken('');
    state.user = null;
    state.sites = [];
    state.activeSiteId = '';
    resetTrendState();
    resetOverviewState();
    showAuth(message || '로그인 세션이 만료되었습니다. 다시 로그인해주세요.', 'error');
  }

  function switchAuthTab(mode) {
    var isLogin = (mode === 'login');
    $('tabLogin').classList.toggle('active', isLogin);
    $('tabSignup').classList.toggle('active', !isLogin);
    show($('loginForm'), isLogin);
    show($('signupForm'), !isLogin);
    if (!isLogin) { refreshSignupTerms(); }
    setMessage($('authMessage'), '', '');
  }

  async function doLogin(username, password) {
    var data = await api('/api/solarview/auth/login', {
      method: 'POST',
      body: { username: username, password: password }
    });
    saveToken(data.sessionToken || '');
    state.user = data;
    state.activeSiteId = '';
    state.requestSeq += 1;
    state.loading = false;
    showApp();
    showOverviewView();
    await loadSites();
  }

  $('tabLogin').addEventListener('click', function () { switchAuthTab('login'); });
  $('tabSignup').addEventListener('click', function () { switchAuthTab('signup'); });

  $('loginForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    var username = ($('loginUsername').value || '').trim().toLowerCase();
    var password = $('loginPassword').value || '';
    if (!username || !password) {
      setMessage($('authMessage'), '아이디와 비밀번호를 입력하세요.', 'error');
      return;
    }
    $('loginButton').disabled = true;
    setMessage($('authMessage'), '로그인 중...', 'info');
    try {
      await doLogin(username, password);
      $('loginPassword').value = '';
      setMessage($('authMessage'), '', '');
    } catch (e) {
      setMessage($('authMessage'), e.message || '로그인하지 못했습니다.', 'error');
    } finally {
      $('loginButton').disabled = false;
    }
  });

  /* ---------------------------- 회원가입 동의 체크박스 · 약관 전문 ---------------------------- */

  function signupTermsState() {
    var service = !!$('termsService').checked;
    var privacy = !!$('termsPrivacy').checked;
    var access = !!$('termsAccess').checked;
    var marketing = !!$('termsMarketing').checked;
    return {
      service: service,
      privacy: privacy,
      access: access,
      marketing: marketing,
      required: service && privacy && access,
      all: service && privacy && access && marketing
    };
  }

  function refreshSignupTerms() {
    var s = signupTermsState();
    $('termsAll').checked = s.all;
    var hint = $('signupTermsHint');
    if (s.required) {
      hint.textContent = s.marketing
        ? '필수·선택 항목에 모두 동의했습니다.'
        : '필수 동의 항목에 동의했습니다. (선택 항목은 동의하지 않아도 가입됩니다.)';
      hint.className = 'terms-hint';
    } else {
      hint.textContent = '필수 동의 항목 3개를 모두 체크해야 가입할 수 있습니다.';
      hint.className = 'terms-hint warn';
    }
    $('signupButton').disabled = !s.required;
    return s;
  }

  function resetSignupTerms() {
    var ids = ['termsAll', 'termsService', 'termsPrivacy', 'termsAccess', 'termsMarketing'];
    ids.forEach(function (id) { $(id).checked = false; });
    refreshSignupTerms();
  }

  function openTermsModal(docKey) {
    var doc = TERMS_DOCS[docKey];
    var body = $('termsModalBody');
    clear(body);
    if (!doc) { return; }
    $('termsModalTitle').textContent = doc.title;
    body.appendChild(el('h4', '', doc.title));
    doc.paragraphs.forEach(function (line) { body.appendChild(el('p', '', line)); });
    show($('termsModal'), true);
  }

  function closeTermsModal() { show($('termsModal'), false); }

  $('termsAll').addEventListener('change', function () {
    var on = !!$('termsAll').checked;
    var ids = ['termsService', 'termsPrivacy', 'termsAccess', 'termsMarketing'];
    ids.forEach(function (id) { $(id).checked = on; });
    refreshSignupTerms();
  });

  ['termsService', 'termsPrivacy', 'termsAccess', 'termsMarketing'].forEach(function (id) {
    $(id).addEventListener('change', refreshSignupTerms);
  });

  $('signupTermsBox').addEventListener('click', function (event) {
    var target = event.target;
    if (target && target.getAttribute && target.getAttribute('data-terms')) {
      openTermsModal(target.getAttribute('data-terms'));
    }
  });

  $('termsModalClose').addEventListener('click', closeTermsModal);
  $('termsModalOk').addEventListener('click', closeTermsModal);
  $('termsModal').addEventListener('click', function (event) {
    if (event.target === $('termsModal')) { closeTermsModal(); }
  });

  refreshSignupTerms();

  $('signupForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    var username = ($('signupUsername').value || '').trim().toLowerCase();
    var name = ($('signupName').value || '').trim();
    var phone = ($('signupPhone').value || '').trim();
    var password = $('signupPassword').value || '';
    var password2 = $('signupPassword2').value || '';
    if (!/^[a-z0-9_.-]{3,32}$/.test(username)) {
      setMessage($('authMessage'), '아이디는 영문 소문자·숫자·_·-·. 로 된 3~32자여야 합니다.', 'error');
      return;
    }
    if (!name) {
      setMessage($('authMessage'), '이름을 입력하세요.', 'error');
      return;
    }
    if (password.length < 6) {
      setMessage($('authMessage'), '비밀번호는 6자 이상이어야 합니다.', 'error');
      return;
    }
    if (password !== password2) {
      setMessage($('authMessage'), '비밀번호가 서로 다릅니다.', 'error');
      return;
    }
    var termsState = refreshSignupTerms();
    if (!termsState.required) {
      setMessage($('authMessage'), '필수 동의 항목(이용약관·개인정보·발전소 접속 허용)에 모두 동의해주세요.', 'error');
      return;
    }
    $('signupButton').disabled = true;
    setMessage($('authMessage'), '가입 중...', 'info');
    try {
      var signupData = await api('/api/solarview/auth/signup', {
        method: 'POST',
        body: {
          username: username, password: password, name: name, phone: phone,
          termsAgreed: true, marketingAgreed: termsState.marketing
        }
      });
      $('signupPassword').value = '';
      $('signupPassword2').value = '';
      if (signupData.pendingApproval === true || !signupData.token) {
        // 신규 가입은 승인 대기(비활성) — 대시보드로 들어가지 않고 로그인 탭에서 안내한다.
        $('signupUsername').value = '';
        $('signupName').value = '';
        $('signupPhone').value = '';
        resetSignupTerms();
        switchAuthTab('login');
        $('loginUsername').value = username;
        $('loginPassword').value = '';
        setMessage($('authMessage'), '회원가입이 접수되었습니다. 입금 확인 및 관리자 승인 후 로그인하실 수 있습니다.', 'ok');
        return;
      }
      setMessage($('authMessage'), '가입이 완료되었습니다. 로그인합니다...', 'ok');
      await doLogin(username, password);
      $('signupUsername').value = '';
      $('signupName').value = '';
      $('signupPhone').value = '';
      resetSignupTerms();
      switchAuthTab('login');
      setMessage($('authMessage'), '', '');
    } catch (e) {
      setMessage($('authMessage'), e.message || '회원가입하지 못했습니다.', 'error');
    } finally {
      refreshSignupTerms();
    }
  });

  $('logoutButton').addEventListener('click', async function () {
    try { await api('/api/solarview/auth/logout', { method: 'POST', body: {} }); } catch (e) { /* 무시 */ }
    saveToken('');
    state.user = null;
    state.sites = [];
    state.activeSiteId = '';
    resetTrendState();
    resetOverviewState();
    renderSiteList();
    showOverviewView();
    renderOverview();
    switchAuthTab('login');
    showAuth('로그아웃되었습니다.', 'ok');
  });

  /* ---------------------------- 발전소 목록 ---------------------------- */

  async function loadSites() {
    var data = await api('/api/solarview/sites');
    state.sites = Array.isArray(data.sites) ? data.sites : [];
    renderSiteList();
    if (state.activeSiteId && !findSite(state.activeSiteId)) {
      state.activeSiteId = '';
    }
    if (state.activeSiteId) {
      var active = findSite(state.activeSiteId);
      show($('overviewView'), false);
      show($('dashboard'), true);
      if (active) { renderDashboardHeader(active); }
    } else {
      showOverviewView();
    }
    renderOverview();
    if (state.sites.length) {
      refreshAllSites(false);
    } else {
      resetOverviewState();
      renderOverview();
      renderSiteList();
    }
  }

  function findSite(id) {
    for (var i = 0; i < state.sites.length; i++) {
      if (state.sites[i].id === id) { return state.sites[i]; }
    }
    return null;
  }

  function siteHostText(site) {
    return (site.host || '') + ':' + (site.port || TYPE_DEFAULT_PORT[site.type] || '');
  }

  function siteCardStatusBadge(site) {
    var stats = el('div', 'site-stats');
    var s = siteSummaries[site.id];
    if (!s || s.phase === 'loading') {
      stats.appendChild(el('span', 'badge gray', '조회 중…'));
      return stats;
    }
    if (s.phase === 'error') {
      stats.appendChild(el('span', 'badge gray', '응답없음'));
      return stats;
    }
    var badgeClass = s.kind === 'bad' ? 'bad' : (s.kind === 'good' ? 'good' : 'warn');
    stats.appendChild(el('span', 'badge ' + badgeClass, s.statusText || '상태'));
    return stats;
  }

  function buildSiteCard(site) {
    var s = siteSummaries[site.id];
    var cardClass = 'site-card';
    if (!s || s.phase === 'loading') { cardClass += ' is-loading'; }
    else if (s.phase === 'error') { cardClass += ' has-error'; }
    else if (s.kind === 'bad') { cardClass += ' has-fault'; }
    var card = el('div', cardClass);
    card.setAttribute('role', 'button');
    card.setAttribute('tabindex', '0');
    card.setAttribute('aria-label', (site.name || '발전소') + ' 단독 모니터링 열기');

    var head = el('div', 'site-card-head');
    var title = el('div', 'site-card-title');
    title.appendChild(el('div', 'site-card-name', site.name || '발전소'));
    title.appendChild(el('div', 'site-card-sub', siteHostText(site)));
    head.appendChild(title);
    head.appendChild(el('span', 'badge', TYPE_LABELS[site.type] || site.type));
    card.appendChild(head);

    card.appendChild(siteCardStatusBadge(site));

    var metrics = el('div', 'site-card-metrics');
    var done = !!(s && s.phase === 'done');
    function addMetric(label, value) {
      var box = el('div', 'site-metric');
      box.appendChild(el('div', 'site-metric-label', label));
      box.appendChild(el('div', 'site-metric-value', value));
      metrics.appendChild(box);
    }
    addMetric('현재 출력', done ? fmt(s.powerKw, 2) + ' kW' : '— kW');
    addMetric('금일', done ? fmtKwh(s.todayKwh, 1) : '— kWh');
    addMetric('누적', done ? fmtKwh(s.totalKwh, 1) : '— kWh');
    card.appendChild(metrics);

    if (s && s.phase === 'error') {
      card.appendChild(el('div', 'site-card-error', '연결·응답 오류 · ' + (s.error || '조회하지 못했습니다.')));
    }

    card.addEventListener('click', function () { selectSite(site.id); });
    card.addEventListener('keydown', function (event) {
      if (event.target !== card) { return; }
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        selectSite(site.id);
      }
    });
    return card;
  }

  function buildSidebarItem(site) {
    var active = site.id === state.activeSiteId;
    var item = el('div', 'site-item' + (active ? ' active' : ''));
    var main = el('button', 'site-item-main');
    main.type = 'button';
    if (active) { main.setAttribute('aria-current', 'page'); }
    main.appendChild(el('div', 'site-item-name', site.name || '발전소'));
    main.appendChild(el('div', 'site-item-sub', (TYPE_LABELS[site.type] || site.type) + ' · ' + siteHostText(site)));
    main.addEventListener('click', function () { selectSite(site.id); });
    item.appendChild(main);

    var actions = el('div', 'site-item-actions');
    var editBtn = el('button', 'icon-btn', '✎');
    editBtn.type = 'button';
    editBtn.title = '수정';
    editBtn.setAttribute('aria-label', '발전소 수정');
    editBtn.addEventListener('click', function (event) {
      event.stopPropagation();
      openSiteModal(site);
    });
    var delBtn = el('button', 'icon-btn', '🗑');
    delBtn.type = 'button';
    delBtn.title = '삭제';
    delBtn.setAttribute('aria-label', '발전소 삭제');
    delBtn.addEventListener('click', function (event) {
      event.stopPropagation();
      deleteSite(site);
    });
    actions.appendChild(editBtn);
    actions.appendChild(delBtn);
    item.appendChild(actions);
    return item;
  }

  function renderSiteList() {
    var list = $('siteList');
    clear(list);
    state.sites.forEach(function (site) { list.appendChild(buildSidebarItem(site)); });
    show($('sidebarEmpty'), state.sites.length === 0);
    var allBtn = $('sidebarOverviewButton');
    if (state.activeSiteId) {
      allBtn.classList.remove('active');
      allBtn.removeAttribute('aria-current');
    } else {
      allBtn.classList.add('active');
      allBtn.setAttribute('aria-current', 'page');
    }
    var grid = $('siteOverviewGrid');
    clear(grid);
    state.sites.forEach(function (site) { grid.appendChild(buildSiteCard(site)); });
    show(grid, state.sites.length > 0);
    show($('siteEmpty'), state.sites.length === 0);
  }

  function showOverviewView() {
    state.activeSiteId = '';
    show($('dashboard'), false);
    show($('overviewView'), true);
    renderSiteList();
    renderOverview();
  }

  function backToOverview() {
    state.requestSeq += 1;
    state.loading = false;
    state.activeSiteId = '';
    trend.seq += 1;
    trend.loading = false;
    $('refreshButton').disabled = false;
    showOverviewView();
    scrollToTop();
  }

  function scrollToTop() {
    try { window.scrollTo(0, 0); } catch (e) { /* 무시 */ }
  }

  async function deleteSite(site) {
    if (!window.confirm('발전소 "' + (site.name || '') + '"을(를) 삭제할까요?')) { return; }
    try {
      await api('/api/solarview/sites?id=' + encodeURIComponent(site.id), { method: 'DELETE' });
      if (state.activeSiteId === site.id) {
        state.requestSeq += 1;
        state.loading = false;
        trend.seq += 1;
        trend.loading = false;
        $('refreshButton').disabled = false;
        state.activeSiteId = '';
        showOverviewView();
      }
      await loadSites();
    } catch (e) {
      window.alert(e.message || '발전소를 삭제하지 못했습니다.');
    }
  }

  /* ---------------------------- 발전소 추가/수정 모달 ---------------------------- */

  function updateSiteTypeFields() {
    var type = $('siteType').value;
    show($('fieldSmaPassword'), type === 'sma_webbox');
    show($('fieldChint'), type === 'hyundaiChint');
    show($('fieldRems'), type === 'rems');
    var prevDefault = TYPE_DEFAULT_PORT[state.modalTypePrev];
    var current = ($('sitePort').value || '').trim();
    if (!current || current === String(prevDefault)) {
      $('sitePort').placeholder = String(TYPE_DEFAULT_PORT[type] || '');
    }
    state.modalTypePrev = type;
  }

  function openSiteModal(site) {
    state.editingSiteId = site ? site.id : '';
    $('siteModalTitle').textContent = site ? '발전소 수정' : '발전소 추가';
    $('siteName').value = site ? (site.name || '') : '';
    $('siteType').value = site ? (site.type || 'kaco_wms') : 'kaco_wms';
    $('siteHost').value = site ? (site.host || '') : '';
    $('sitePort').value = site && site.port ? String(site.port) : '';
    $('sitePassword').value = site ? (site.password || '') : '';
    $('siteUnitIdChint').value = site && site.type === 'hyundaiChint' && site.unitId ? String(site.unitId) : '';
    $('siteTransport').value = site && site.modbusTransport === 'modbusTcp' ? 'modbusTcp' : 'rtuOverTcp';
    $('siteModel').value = site ? (site.model || '') : '';
    $('siteUnitIdRems').value = site && site.type === 'rems' && site.unitId ? String(site.unitId) : '';
    $('sitePort').placeholder = String(TYPE_DEFAULT_PORT[$('siteType').value] || '');
    state.modalTypePrev = $('siteType').value;
    updateSiteTypeFields();
    setMessage($('siteFormMessage'), '', '');
    show($('siteModal'), true);
    $('siteName').focus();
  }

  function closeSiteModal() {
    show($('siteModal'), false);
    state.editingSiteId = '';
  }

  /* 기본 한도(5개)에 도달했으면 모달을 열지 않고 안내한다. */
  function canAddSite() {
    if (state.sites.length >= SOLARVIEW_MAX_SITES) {
      window.alert(SOLARVIEW_MAX_SITES_MESSAGE);
      return false;
    }
    return true;
  }

  $('addSiteButton').addEventListener('click', function () { if (canAddSite()) { openSiteModal(null); } });
  $('emptyAddSiteButton').addEventListener('click', function () { if (canAddSite()) { openSiteModal(null); } });
  $('backToListButton').addEventListener('click', backToOverview);
  $('sidebarOverviewButton').addEventListener('click', backToOverview);
  $('dashSiteEditButton').addEventListener('click', function () {
    var site = findSite(state.activeSiteId);
    if (site) { openSiteModal(site); }
  });
  $('siteModalClose').addEventListener('click', closeSiteModal);
  $('siteCancelButton').addEventListener('click', closeSiteModal);
  $('siteType').addEventListener('change', updateSiteTypeFields);
  $('siteModal').addEventListener('click', function (event) {
    if (event.target === $('siteModal')) { closeSiteModal(); }
  });
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && !$('siteModal').classList.contains('hidden')) { closeSiteModal(); }
    if (event.key === 'Escape' && !$('termsModal').classList.contains('hidden')) { closeTermsModal(); }
  });

  $('siteForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    var type = $('siteType').value;
    var name = ($('siteName').value || '').trim();
    var host = ($('siteHost').value || '').trim();
    var portText = ($('sitePort').value || '').trim();
    if (!name) { setMessage($('siteFormMessage'), '발전소 이름을 입력하세요.', 'error'); return; }
    if (!host) { setMessage($('siteFormMessage'), '호스트(DDNS 또는 공인 IP)를 입력하세요.', 'error'); return; }
    if (!state.editingSiteId && state.sites.length >= SOLARVIEW_MAX_SITES) {
      setMessage($('siteFormMessage'), SOLARVIEW_MAX_SITES_MESSAGE, 'error');
      return;
    }
    var site = { name: name, type: type, host: host };
    if (state.editingSiteId) { site.id = state.editingSiteId; }
    if (portText) {
      if (!/^[0-9]+$/.test(portText) || Number(portText) < 1 || Number(portText) > 65535) {
        setMessage($('siteFormMessage'), '포트는 1~65535 사이 숫자여야 합니다.', 'error');
        return;
      }
      site.port = parseInt(portText, 10);
    }
    if (type === 'sma_webbox') {
      site.password = $('sitePassword').value || '';
    } else if (type === 'hyundaiChint') {
      var unitText = ($('siteUnitIdChint').value || '').trim();
      if (unitText) {
        if (!/^[0-9]+$/.test(unitText) || Number(unitText) < 1 || Number(unitText) > 247) {
          setMessage($('siteFormMessage'), 'Unit ID는 1~247 사이 숫자여야 합니다.', 'error');
          return;
        }
        site.unitId = parseInt(unitText, 10);
      }
      site.modbusTransport = $('siteTransport').value;
      site.model = ($('siteModel').value || '').trim();
    } else if (type === 'rems') {
      var stationText = ($('siteUnitIdRems').value || '').trim();
      if (stationText) {
        if (!/^[0-9]+$/.test(stationText) || Number(stationText) < 1 || Number(stationText) > 255) {
          setMessage($('siteFormMessage'), '국번(Station ID)은 1~255 사이 숫자여야 합니다.', 'error');
          return;
        }
        site.unitId = parseInt(stationText, 10);
      }
    }
    $('siteSaveButton').disabled = true;
    setMessage($('siteFormMessage'), '저장 중...', 'info');
    try {
      await api('/api/solarview/sites', { method: 'POST', body: { site: site } });
      closeSiteModal();
      await loadSites();
      if (state.activeSiteId) {
        var active = findSite(state.activeSiteId);
        if (active) { renderDashboardHeader(active); loadSiteData(false); }
      }
    } catch (e) {
      setMessage($('siteFormMessage'), e.message || '발전소를 저장하지 못했습니다.', 'error');
    } finally {
      $('siteSaveButton').disabled = false;
    }
  });

  /* ---------------------------- 대시보드 ---------------------------- */

  async function selectSite(id) {
    var site = findSite(id);
    if (!site) { return; }
    state.activeSiteId = id;
    state.requestSeq += 1;
    state.loading = false;
    $('refreshButton').disabled = false;
    show($('overviewView'), false);
    show($('dashboard'), true);
    scrollToTop();
    renderSiteList();
    renderDashboardHeader(site);
    resetTrendForSite(site);
    await loadSiteData(false);
  }

  function renderDashboardHeader(site) {
    $('dashSiteName').textContent = site.name || '발전소';
    $('dashSiteType').textContent = TYPE_LABELS[site.type] || site.type;
    var meta = siteHostText(site);
    if (site.model) { meta += ' · ' + site.model; }
    if (site.type === 'hyundaiChint' && site.unitId) { meta += ' · Unit ID ' + site.unitId; }
    if (site.type === 'rems' && site.unitId) { meta += ' · 국번 ' + site.unitId; }
    $('dashSiteMeta').textContent = meta;
  }

  function setKpi(powerText, powerSub, todayText, todaySub, totalText, totalSub, statusText, statusSub, statusClass) {
    $('kpiPower').textContent = powerText;
    $('kpiPowerSub').textContent = powerSub || '';
    $('kpiToday').textContent = todayText;
    $('kpiTodaySub').textContent = todaySub || '';
    $('kpiTotal').textContent = totalText;
    $('kpiTotalSub').textContent = totalSub || '';
    var statusEl = $('kpiStatus');
    statusEl.textContent = statusText;
    statusEl.className = 'kpi-value' + (statusClass ? ' ' + statusClass : '');
    $('kpiStatusSub').textContent = statusSub || '';
  }

  function resetKpis() {
    setKpi('—', '', '—', '', '—', '', '—', '', '');
  }

  function setFault(text, isWarn) {
    var banner = $('faultBanner');
    if (!text) {
      show(banner, false);
      banner.textContent = '';
      return;
    }
    banner.textContent = text;
    banner.className = 'fault-banner' + (isWarn ? ' warn' : '');
    show(banner, true);
  }

  function addDetail(grid, label, value, sub) {
    var item = el('div', 'detail-item');
    item.appendChild(el('div', 'detail-label', label));
    item.appendChild(el('div', 'detail-value', value));
    if (sub) { item.appendChild(el('div', 'detail-sub', sub)); }
    grid.appendChild(item);
  }

  function addDeviceRow(card, label, value) {
    var row = el('div', 'device-row');
    row.appendChild(el('span', '', label));
    row.appendChild(el('span', '', value));
    card.appendChild(row);
  }

  function renderDetailSections(sections) {
    var area = $('detailArea');
    clear(area);
    sections.forEach(function (section) {
      var panel = el('div', 'panel');
      var h = el('h3');
      h.appendChild(document.createTextNode(section.title));
      if (section.hint) { h.appendChild(el('span', 'hint', ' ' + section.hint)); }
      panel.appendChild(h);
      panel.appendChild(section.body);
      area.appendChild(panel);
    });
  }

  function detailGridNode() { return el('div', 'detail-grid'); }

  async function loadSiteData(force) {
    var site = findSite(state.activeSiteId);
    if (!site) { return; }
    if (state.loading) { return; }
    state.loading = true;
    var seq = ++state.requestSeq;
    setMessage($('dashMessage'), '인버터에 연결하는 중...', 'info');
    $('refreshButton').disabled = true;
    try {
      var result;
      if (site.type === 'sma_webbox') {
        result = await querySma(site, force);
      } else if (site.type === 'hyundaiChint') {
        result = await queryChint(site, force);
      } else if (site.type === 'rems') {
        result = await queryRems(site, force);
      } else {
        result = await queryKaco(site, force);
      }
      if (seq !== state.requestSeq) { return; }
      var snapshot = renderResult(site, result);
      prepareTrendSection(site);
      if (site.type === 'kaco_wms') {
        loadTrend(false);
      } else {
        recordTrendSnapshot(site, snapshot);
        renderSnapshotTrend(site);
      }
      setMessage($('dashMessage'), '', '');
      $('dashUpdated').textContent = '업데이트 ' + kstTimeString() + (result.cached ? ' · 캐시' : '');
    } catch (e) {
      if (seq !== state.requestSeq) { return; }
      resetKpis();
      setFault('');
      clear($('detailArea'));
      $('rawLog').textContent = '—';
      $('dashUpdated').textContent = '';
      if (site.type === 'kaco_wms' && !trend.data) {
        setMessage($('trendMessage'), '실시간 조회에 실패했습니다. ↻ 새로고침 버튼으로 트렌드만 다시 불러올 수 있습니다.', 'info');
      }
      setMessage($('dashMessage'), (e && e.message) ? e.message : '조회하지 못했습니다.', 'error');
    } finally {
      if (seq === state.requestSeq) {
        state.loading = false;
        $('refreshButton').disabled = false;
      }
    }
  }

  $('refreshButton').addEventListener('click', function () { loadSiteData(true); });

  /* ---------------------------- 트렌드 카드 (KACO 통계 · 타 기종 조회 누적) ---------------------------- */

  function pad2(n) { return (n < 10 ? '0' : '') + n; }

  function kstNowParts() {
    var d = new Date(Date.now() + (9 * 60 * 60 * 1000));
    return { year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate() };
  }

  function kstPartsOf(ms) {
    var d = new Date(Number(ms) + (9 * 60 * 60 * 1000));
    return { year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate(), hour: d.getUTCHours(), minute: d.getUTCMinutes() };
  }

  function daysInMonth(year, month) { return new Date(Date.UTC(year, month, 0)).getUTCDate(); }

  function shiftTrendAnchor(anchor, period, delta) {
    if (period === 'hour') {
      var d = new Date(Date.UTC(anchor.year, anchor.month - 1, anchor.day + delta));
      return { year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate() };
    }
    if (period === 'day') {
      var total = anchor.year * 12 + (anchor.month - 1) + delta;
      return { year: Math.floor(total / 12), month: (total % 12) + 1, day: 1 };
    }
    return { year: anchor.year + delta, month: 1, day: 1 };
  }

  function trendCanGoNext(period, anchor, now) {
    if (period === 'hour') {
      if (anchor.year !== now.year) { return anchor.year < now.year; }
      if (anchor.month !== now.month) { return anchor.month < now.month; }
      return anchor.day < now.day;
    }
    if (period === 'day') {
      return anchor.year < now.year || (anchor.year === now.year && anchor.month < now.month);
    }
    return anchor.year < now.year;
  }

  function trendCanGoPrev(anchor) { return anchor.year > TREND_MIN_YEAR; }

  function trendYearStart(anchorYear) { return Math.max(TREND_MIN_YEAR, anchorYear - (TREND_YEAR_WINDOW - 1)); }

  function trendAnchorLabel(period, anchor) {
    if (period === 'hour') { return anchor.year + '-' + pad2(anchor.month) + '-' + pad2(anchor.day); }
    if (period === 'day') { return anchor.year + '-' + pad2(anchor.month); }
    if (period === 'month') { return String(anchor.year); }
    var start = trendYearStart(anchor.year);
    return start === anchor.year ? String(anchor.year) : (start + '–' + anchor.year);
  }

  function resetTrendState() {
    trend.seq += 1;
    trend.loading = false;
    trend.data = null;
    trend.anchor = null;
    trend.period = 'hour';
  }

  function resetOverviewState() {
    overview.seq += 1;
    overview.loading = false;
    siteSummaries = {};
  }

  /* 타 기종(SMA · HD현대 · REMS) 조회 누적 — 계정·발전소 id 별로 분리 저장, 비밀번호·세션은 저장하지 않는다 */

  function trendSnapshotKey(site) {
    var user = (state.user && state.user.username) ? String(state.user.username) : '';
    var siteId = (site && site.id) ? String(site.id) : '';
    return TREND_SNAPSHOT_KEY + ':' + user + ':' + siteId;
  }

  function loadTrendSnapshots(site) {
    try {
      var raw = localStorage.getItem(trendSnapshotKey(site));
      var arr = raw ? JSON.parse(raw) : [];
      if (!Array.isArray(arr)) { return []; }
      var out = [];
      arr.forEach(function (item) {
        if (!item || typeof item !== 'object') { return; }
        if (!isNum(item.at)) { return; }
        out.push({
          at: Number(item.at),
          p: isNum(item.p) ? Number(item.p) : null,
          d: isNum(item.d) ? Number(item.d) : null,
          t: isNum(item.t) ? Number(item.t) : null
        });
      });
      out.sort(function (a, b) { return a.at - b.at; });
      return out.slice(-TREND_SNAPSHOT_MAX);
    } catch (e) {
      return [];
    }
  }

  function saveTrendSnapshots(site, list) {
    try {
      localStorage.setItem(trendSnapshotKey(site), JSON.stringify(list.slice(-TREND_SNAPSHOT_MAX)));
    } catch (e) { /* 저장소를 쓸 수 없으면 이번 화면에서만 보임 */ }
  }

  function recordTrendSnapshot(site, snap) {
    if (!site || !site.id || !snap) { return; }
    var item = {
      at: isNum(snap.at) ? Number(snap.at) : Date.now(),
      p: isNum(snap.p) ? Number(snap.p) : null,
      d: isNum(snap.d) ? Number(snap.d) : null,
      t: isNum(snap.t) ? Number(snap.t) : null
    };
    if (item.p === null && item.d === null && item.t === null) { return; }
    var list = loadTrendSnapshots(site);
    var last = list.length ? list[list.length - 1] : null;
    if (last && (item.at - last.at) < TREND_SNAPSHOT_MIN_INTERVAL_MS) {
      list[list.length - 1] = item;
    } else {
      list.push(item);
    }
    saveTrendSnapshots(site, list);
  }

  function clearTrendSnapshots(site) {
    try { localStorage.removeItem(trendSnapshotKey(site)); } catch (e) { /* 무시 */ }
  }

  /* 순수 인라인 SVG 차트 (외부 라이브러리 없음 · createElementNS 와 textContent 만 사용) */

  function svgEl(tag, attrs) {
    var node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) { node.setAttribute(key, String(attrs[key])); });
    }
    return node;
  }

  function trendNiceStep(maxValue, ticks) {
    if (!(maxValue > 0)) { return 1; }
    var rough = maxValue / ticks;
    var mag = Math.pow(10, Math.floor(Math.log(rough) / Math.LN10));
    var norm = rough / mag;
    var mul = norm <= 1 ? 1 : (norm <= 2 ? 2 : (norm <= 2.5 ? 2.5 : (norm <= 5 ? 5 : 10)));
    return mul * mag;
  }

  function trendTickText(v) {
    if (!isNum(v)) { return ''; }
    var n = Number(v);
    var digits = Math.abs(n) >= 100 ? 0 : 1;
    return n.toLocaleString('ko-KR', { maximumFractionDigits: digits });
  }

  function trendValueText(v, unit) {
    if (!isNum(v)) { return '값 없음'; }
    return fmt(v, unit === 'kWh' ? 1 : 2) + ' ' + unit;
  }

  function buildTrendBarChart(items, unit, onPick) {
    var W = 760, H = 280, L = 56, R = 14, T = 16, B = 34;
    var plotW = W - L - R;
    var plotH = H - T - B;
    var baseY = T + plotH;
    var maxVal = 0;
    items.forEach(function (it) {
      if (isNum(it.value) && Number(it.value) > maxVal) { maxVal = Number(it.value); }
    });
    var step = trendNiceStep(maxVal > 0 ? maxVal : 1, 4);
    var tickCount = Math.max(1, Math.ceil((maxVal > 0 ? maxVal : step) / step));
    var top = step * tickCount;
    var svg = svgEl('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'trend-svg', role: 'img', 'aria-label': '트렌드 막대그래프' });
    for (var t = 0; t <= tickCount; t++) {
      var val = step * t;
      var gy = baseY - (plotH * (val / top));
      svg.appendChild(svgEl('line', { x1: L, y1: gy.toFixed(1), x2: W - R, y2: gy.toFixed(1), class: 'trend-grid-line' }));
      var yLabel = svgEl('text', { x: L - 8, y: (gy + 4).toFixed(1), 'text-anchor': 'end', class: 'trend-axis-text' });
      yLabel.textContent = trendTickText(val);
      svg.appendChild(yLabel);
    }
    var n = items.length;
    if (!n) { return svg; }
    var slot = plotW / n;
    var barW = Math.max(2, Math.min(30, slot * 0.62));
    var labelEvery = Math.max(1, Math.ceil(n / 12));
    var bars = [];
    for (var i = 0; i < n; i++) {
      var it = items[i];
      var cx = L + slot * (i + 0.5);
      var hasVal = isNum(it.value);
      var v = hasVal ? Math.max(0, Number(it.value)) : 0;
      var h = top > 0 ? plotH * (v / top) : 0;
      if (hasVal && h < 1.5) { h = 1.5; }
      var bar = svgEl('rect', {
        x: (cx - barW / 2).toFixed(1),
        y: (baseY - h).toFixed(1),
        width: barW.toFixed(1),
        height: h.toFixed(1),
        rx: Math.min(3, barW / 3).toFixed(1),
        class: 'trend-bar' + (hasVal ? '' : ' null-bar')
      });
      svg.appendChild(bar);
      bars.push(bar);
      if (i % labelEvery === 0) {
        var xText = svgEl('text', { x: cx.toFixed(1), y: (H - 10).toFixed(1), 'text-anchor': 'middle', class: 'trend-axis-text' });
        xText.textContent = it.label;
        svg.appendChild(xText);
      }
    }
    for (var j = 0; j < n; j++) {
      var hit = svgEl('rect', { x: (L + slot * j).toFixed(1), y: T.toFixed(1), width: slot.toFixed(1), height: plotH.toFixed(1), class: 'trend-hit' });
      (function (idx, barNode) {
        var activate = function () {
          for (var b = 0; b < bars.length; b++) { bars[b].classList.remove('active'); }
          if (barNode.classList) { barNode.classList.add('active'); }
          if (onPick) { onPick(idx, items[idx]); }
        };
        hit.addEventListener('mouseenter', activate);
        hit.addEventListener('click', activate);
        hit.addEventListener('touchstart', activate, { passive: true });
      })(j, bars[j]);
      svg.appendChild(hit);
    }
    return svg;
  }

  function buildTrendLineChart(items, unit, onPick) {
    var W = 760, H = 260, L = 56, R = 14, T = 16, B = 32;
    var plotW = W - L - R;
    var plotH = H - T - B;
    var baseY = T + plotH;
    var maxVal = 0;
    items.forEach(function (it) {
      if (isNum(it.value) && Number(it.value) > maxVal) { maxVal = Number(it.value); }
    });
    var step = trendNiceStep(maxVal > 0 ? maxVal : 1, 4);
    var tickCount = Math.max(1, Math.ceil((maxVal > 0 ? maxVal : step) / step));
    var top = step * tickCount;
    var svg = svgEl('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'trend-svg', role: 'img', 'aria-label': '트렌드 선 그래프' });
    for (var t = 0; t <= tickCount; t++) {
      var val = step * t;
      var gy = baseY - (plotH * (val / top));
      svg.appendChild(svgEl('line', { x1: L, y1: gy.toFixed(1), x2: W - R, y2: gy.toFixed(1), class: 'trend-grid-line' }));
      var yLabel = svgEl('text', { x: L - 8, y: (gy + 4).toFixed(1), 'text-anchor': 'end', class: 'trend-axis-text' });
      yLabel.textContent = trendTickText(val);
      svg.appendChild(yLabel);
    }
    var n = items.length;
    if (!n) { return svg; }
    var slot = plotW / n;
    var labelEvery = Math.max(1, Math.ceil(n / 10));
    var pts = [];
    for (var i = 0; i < n; i++) {
      var cx = L + slot * (i + 0.5);
      if (i % labelEvery === 0) {
        var xText = svgEl('text', { x: cx.toFixed(1), y: (H - 10).toFixed(1), 'text-anchor': 'middle', class: 'trend-axis-text' });
        xText.textContent = items[i].label;
        svg.appendChild(xText);
      }
      if (isNum(items[i].value)) {
        var v = Math.max(0, Number(items[i].value));
        pts.push({ i: i, x: cx, y: baseY - (plotH * (v / top)) });
      }
    }
    if (pts.length >= 2) {
      var dLine = 'M' + pts[0].x.toFixed(1) + ' ' + pts[0].y.toFixed(1);
      for (var p = 1; p < pts.length; p++) { dLine += ' L' + pts[p].x.toFixed(1) + ' ' + pts[p].y.toFixed(1); }
      var dArea = dLine + ' L' + pts[pts.length - 1].x.toFixed(1) + ' ' + baseY.toFixed(1) + ' L' + pts[0].x.toFixed(1) + ' ' + baseY.toFixed(1) + ' Z';
      svg.appendChild(svgEl('path', { d: dArea, class: 'trend-area' }));
      svg.appendChild(svgEl('path', { d: dLine, class: 'trend-line' }));
    }
    var dots = {};
    for (var k = 0; k < pts.length; k++) {
      var dot = svgEl('circle', { cx: pts[k].x.toFixed(1), cy: pts[k].y.toFixed(1), r: pts.length > 40 ? '2.5' : '3.5', class: 'trend-dot' });
      svg.appendChild(dot);
      dots[pts[k].i] = dot;
    }
    if (!pts.length) { return svg; }
    for (var j = 0; j < n; j++) {
      var nearest = pts[0].i;
      for (var q = 1; q < pts.length; q++) {
        if (Math.abs(pts[q].i - j) < Math.abs(nearest - j)) { nearest = pts[q].i; }
      }
      var hit = svgEl('rect', { x: (L + slot * j).toFixed(1), y: T.toFixed(1), width: slot.toFixed(1), height: plotH.toFixed(1), class: 'trend-hit' });
      (function (pickIdx, dotNode) {
        var activate = function () {
          Object.keys(dots).forEach(function (key) { dots[key].classList.remove('active'); });
          if (dotNode && dotNode.classList) { dotNode.classList.add('active'); }
          if (onPick) { onPick(pickIdx, items[pickIdx]); }
        };
        hit.addEventListener('mouseenter', activate);
        hit.addEventListener('click', activate);
        hit.addEventListener('touchstart', activate, { passive: true });
      })(nearest, dots[nearest]);
      svg.appendChild(hit);
    }
    return svg;
  }

  function addTrendSummary(container, label, value, sub) {
    var item = el('div', 'trend-sum-item');
    item.appendChild(el('div', 'trend-sum-label', label));
    item.appendChild(el('div', 'trend-sum-value', value));
    if (sub) { item.appendChild(el('div', 'trend-sum-sub', sub)); }
    container.appendChild(item);
  }

  function buildTrendTable(container, items, unit, columnTitle) {
    var table = el('table', 'trend-table');
    var thead = el('thead');
    var hr = el('tr');
    hr.appendChild(el('th', '', columnTitle));
    hr.appendChild(el('th', '', '값 (' + unit + ')'));
    thead.appendChild(hr);
    table.appendChild(thead);
    var tbody = el('tbody');
    items.forEach(function (it) {
      var tr = el('tr');
      tr.appendChild(el('td', '', it.tip || it.label));
      tr.appendChild(el('td', '', isNum(it.value) ? fmt(it.value, unit === 'kWh' ? 1 : 2) : '—'));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    container.appendChild(table);
  }

  function prepareTrendSection(site) {
    var isKaco = !!site && site.type === 'kaco_wms';
    show($('trendKaco'), isKaco);
    show($('trendSnapshot'), !isKaco);
    if (!site) { return; }
    if (isKaco) {
      $('trendSub').textContent = 'KACO WMS 통계 · 기간 버튼으로 발전 추이를 봅니다';
    } else {
      $('trendSub').textContent = ((TYPE_LABELS[site.type] || site.type) + ' · 실시간 조회 누적 기록');
      $('trendSnapshotNote').textContent = 'SMA WebBox · HD현대 H125 · 금비전자/REMS는 공개 프로토콜이 과거 날짜별 통계를 제공하지 않아 인버터에서 과거 그래프를 불러올 수 없습니다. 대신 이 브라우저가 실시간 조회에 성공할 때마다 시각·현재 출력·금일·누적을 저장해(최근 ' + TREND_SNAPSHOT_MAX + '건) 추이를 보여 줍니다. 비밀번호와 세션은 저장하지 않습니다.';
    }
  }

  function updateTrendControls(site) {
    var now = kstNowParts();
    if (!trend.anchor) { trend.anchor = now; }
    var period = trend.period;
    var anchor = trend.anchor;
    var box = $('trendPeriods');
    if (box) {
      var buttons = box.getElementsByTagName('button');
      for (var i = 0; i < buttons.length; i++) {
        var active = buttons[i].getAttribute('data-period') === period;
        if (active) { buttons[i].classList.add('active'); } else { buttons[i].classList.remove('active'); }
        buttons[i].setAttribute('aria-pressed', active ? 'true' : 'false');
      }
    }
    $('trendAnchor').textContent = trendAnchorLabel(period, anchor);
    $('trendPrev').disabled = !!trend.loading || !trendCanGoPrev(anchor);
    $('trendNext').disabled = !!trend.loading || !trendCanGoNext(period, anchor, now);
    $('trendRefresh').disabled = !!trend.loading;
  }

  function renderKacoTrend(site, items, unit, period, anchor) {
    var wrap = $('trendChartWrap');
    var summary = $('trendSummary');
    var tableWrap = $('trendTable');
    clear(wrap);
    clear(summary);
    clear(tableWrap);
    var valid = 0;
    var sum = 0;
    var maxVal = null;
    items.forEach(function (it) {
      if (isNum(it.value)) {
        var v = Number(it.value);
        valid += 1;
        sum += v;
        if (maxVal === null || v > maxVal) { maxVal = v; }
      }
    });
    if (!valid) {
      setMessage($('trendMessage'), '선택한 기간에 표시할 통계가 없습니다. 인버터 SD카드에 해당 기간 자료가 없거나 통계 기능이 꺼져 있을 수 있습니다.', 'info');
      $('trendTip').textContent = '—';
    } else {
      setMessage($('trendMessage'), '', '');
      wrap.appendChild(buildTrendBarChart(items, unit, function (idx, item) {
        $('trendTip').textContent = item.tip + ' · ' + trendValueText(item.value, unit);
      }));
      $('trendTip').textContent = '막대를 누르거나 마우스를 올리면 날짜·값이 표시됩니다.';
    }
    var digits = unit === 'kWh' ? 1 : 2;
    addTrendSummary(summary, '합계', valid ? fmt(sum, digits) + ' ' + unit : '—', valid ? '관측 ' + valid + '개' : '');
    addTrendSummary(summary, '평균', valid ? fmt(sum / valid, digits) + ' ' + unit : '—', '');
    addTrendSummary(summary, '최대', maxVal !== null ? fmt(maxVal, digits) + ' ' + unit : '—', '');
    var columnTitle = period === 'hour' ? '시각' : (period === 'day' ? '날짜' : (period === 'month' ? '월' : '연도'));
    buildTrendTable(tableWrap, items, unit, columnTitle);
    updateTrendControls(site);
  }

  function renderSnapshotTrend(site) {
    if (!site || site.type === 'kaco_wms') { return; }
    var list = loadTrendSnapshots(site);
    var chartWrap = $('trendSnapshotChart');
    var summary = $('trendSnapshotSummary');
    clear(chartWrap);
    clear(summary);
    if (!list.length) {
      $('trendSnapshotTip').textContent = '아직 저장된 기록이 없습니다. 실시간 조회가 성공할 때마다 자동으로 기록됩니다.';
      addTrendSummary(summary, '현재 출력 (최신)', '—', '기록 0건');
      addTrendSummary(summary, '금일 발전량 (최신)', '—', '');
      addTrendSummary(summary, '누적 발전량 (최신)', '—', '');
      return;
    }
    var items = [];
    list.forEach(function (s) {
      var p = kstPartsOf(s.at);
      var dateText = p.year + '-' + pad2(p.month) + '-' + pad2(p.day);
      var timeText = pad2(p.hour) + ':' + pad2(p.minute);
      items.push({ label: timeText, tip: dateText + ' ' + timeText, value: s.p, d: s.d, t: s.t });
    });
    var withPower = 0;
    items.forEach(function (it) { if (isNum(it.value)) { withPower += 1; } });
    if (withPower) {
      chartWrap.appendChild(buildTrendLineChart(items, 'kW', function (idx, item) {
        var extra = '';
        if (isNum(item.d)) { extra += ' · 금일 ' + fmt(item.d, 1) + ' kWh'; }
        if (isNum(item.t)) { extra += ' · 누적 ' + fmt(item.t, 1) + ' kWh'; }
        $('trendSnapshotTip').textContent = item.tip + ' · ' + fmt(item.value, 2) + ' kW' + extra;
      }));
    } else {
      chartWrap.appendChild(el('div', 'trend-note', '현재 출력(kW) 기록이 없습니다.'));
    }
    var first = list[0];
    var last = list[list.length - 1];
    var firstText = items[0].tip;
    var lastText = items[items.length - 1].tip;
    $('trendSnapshotTip').textContent = '기록 ' + list.length + '건 · ' + firstText + ' ~ ' + lastText + ' · 점을 누르면 값이 표시됩니다.';
    addTrendSummary(summary, '현재 출력 (최신)', isNum(last.p) ? fmt(last.p, 2) + ' kW' : '—', lastText + ' 기록');
    var dDelta = (isNum(first.d) && isNum(last.d)) ? Number(last.d) - Number(first.d) : null;
    addTrendSummary(summary, '금일 발전량 (최신)', isNum(last.d) ? fmt(last.d, 1) + ' kWh' : '—',
      isNum(dDelta) ? ('기록 시작 대비 ' + (dDelta >= 0 ? '+' : '') + fmt(dDelta, 1) + ' kWh') : '');
    var tDelta = (isNum(first.t) && isNum(last.t)) ? Number(last.t) - Number(first.t) : null;
    addTrendSummary(summary, '누적 발전량 (최신)', isNum(last.t) ? fmt(last.t, 1) + ' kWh' : '—',
      isNum(tDelta) ? ('기록 시작 대비 ' + (tDelta >= 0 ? '+' : '') + fmt(tDelta, 1) + ' kWh') : '');
  }

  function resetTrendForSite(site) {
    trend.seq += 1;
    trend.loading = false;
    trend.data = null;
    trend.anchor = kstNowParts();
    prepareTrendSection(site);
    clear($('trendChartWrap'));
    clear($('trendSummary'));
    clear($('trendTable'));
    clear($('trendSnapshotChart'));
    clear($('trendSnapshotSummary'));
    $('trendTip').textContent = '—';
    $('trendSnapshotTip').textContent = '—';
    if (site.type === 'kaco_wms') {
      setMessage($('trendMessage'), '실시간 조회 중...', 'info');
      updateTrendControls(site);
    } else {
      setMessage($('trendMessage'), '', '');
      renderSnapshotTrend(site);
    }
  }

  async function trendQueryKaco(site, command, args, force) {
    var body = { type: 'kaco_wms', host: site.host, port: site.port, command: command, args: args };
    if (force) { body.force = true; }
    return api('/api/solarview/query', { method: 'POST', body: body });
  }

  async function loadTrend(force) {
    var site = findSite(state.activeSiteId);
    if (!site || site.type !== 'kaco_wms') { return; }
    var now = kstNowParts();
    if (!trend.anchor) { trend.anchor = now; }
    var seq = trend.seq + 1;
    trend.seq = seq;
    var period = trend.period;
    var anchor = { year: trend.anchor.year, month: trend.anchor.month, day: trend.anchor.day };
    trend.loading = true;
    trend.data = null;
    setMessage($('trendMessage'), '통계를 불러오는 중...', 'info');
    clear($('trendChartWrap'));
    clear($('trendSummary'));
    clear($('trendTable'));
    $('trendTip').textContent = '불러오는 중...';
    updateTrendControls(site);

    var items = [];
    var unit = 'kWh';
    try {
      if (period === 'hour') {
        unit = 'kW';
        var resHour = await trendQueryKaco(site, 27, [TREND_KACO_GROUP, anchor.year, anchor.month, anchor.day], force);
        if (seq !== trend.seq) { return; }
        var points = (resHour && resHour.available && Array.isArray(resHour.points)) ? resHour.points : [];
        var dateText = anchor.year + '-' + pad2(anchor.month) + '-' + pad2(anchor.day);
        points.forEach(function (p) {
          var hh = pad2(Number(p.hour) || 0);
          var mm = pad2(Number(p.minute) || 0);
          items.push({ label: hh + ':' + mm, tip: dateText + ' ' + hh + ':' + mm, value: isNum(p.value) ? Number(p.value) : null });
        });
      } else if (period === 'day') {
        var days = daysInMonth(anchor.year, anchor.month);
        var lastDay = (anchor.year === now.year && anchor.month === now.month) ? now.day : days;
        for (var d = 1; d <= lastDay; d++) {
          if (seq !== trend.seq) { return; }
          setMessage($('trendMessage'), '일별 합계 불러오는 중… (' + d + '/' + lastDay + ')', 'info');
          var resDay = await trendQueryKaco(site, 28, [TREND_KACO_GROUP, anchor.year, anchor.month, d], force);
          if (seq !== trend.seq) { return; }
          items.push({
            label: String(d) + '일',
            tip: anchor.year + '-' + pad2(anchor.month) + '-' + pad2(d),
            value: (resDay && resDay.available && isNum(resDay.value)) ? Number(resDay.value) : null
          });
        }
      } else if (period === 'month') {
        var lastMonth = anchor.year === now.year ? now.month : 12;
        for (var m = 1; m <= lastMonth; m++) {
          if (seq !== trend.seq) { return; }
          setMessage($('trendMessage'), '월별 합계 불러오는 중… (' + m + '/' + lastMonth + ')', 'info');
          var resMonth = await trendQueryKaco(site, 29, [TREND_KACO_GROUP, anchor.year, m, 1], force);
          if (seq !== trend.seq) { return; }
          items.push({
            label: m + '월',
            tip: anchor.year + '년 ' + m + '월',
            value: (resMonth && resMonth.available && isNum(resMonth.value)) ? Number(resMonth.value) : null
          });
        }
      } else {
        var startYear = trendYearStart(anchor.year);
        var totalSteps = 0;
        for (var y0 = startYear; y0 <= anchor.year; y0++) {
          totalSteps += (y0 === now.year) ? now.month : 12;
        }
        var doneSteps = 0;
        for (var y = startYear; y <= anchor.year; y++) {
          var maxMonth = (y === now.year) ? now.month : 12;
          var yearSum = 0;
          var yearAny = false;
          for (var mm = 1; mm <= maxMonth; mm++) {
            if (seq !== trend.seq) { return; }
            doneSteps += 1;
            setMessage($('trendMessage'), '연별 합계 불러오는 중… (' + doneSteps + '/' + totalSteps + ')', 'info');
            var resYear = await trendQueryKaco(site, 29, [TREND_KACO_GROUP, y, mm, 1], force);
            if (seq !== trend.seq) { return; }
            if (resYear && resYear.available && isNum(resYear.value)) {
              yearSum += Number(resYear.value);
              yearAny = true;
            }
          }
          items.push({ label: y + '년', tip: y + '년 합계', value: yearAny ? yearSum : null });
        }
      }
      if (seq !== trend.seq) { return; }
      trend.loading = false;
      trend.data = { period: period, anchor: anchor, unit: unit, items: items };
      renderKacoTrend(site, items, unit, period, anchor);
    } catch (e) {
      if (seq !== trend.seq) { return; }
      trend.loading = false;
      setMessage($('trendMessage'), (e && e.message) ? e.message : '통계를 불러오지 못했습니다.', 'error');
      $('trendTip').textContent = '—';
      updateTrendControls(site);
    }
  }

  $('trendPeriods').addEventListener('click', function (event) {
    var target = event.target;
    while (target && target !== this && !(target.getAttribute && target.getAttribute('data-period'))) {
      target = target.parentNode;
    }
    if (!target || target === this) { return; }
    var period = target.getAttribute('data-period');
    if (!period || !TREND_PERIOD_LABELS[period] || period === trend.period) { return; }
    trend.period = period;
    trend.anchor = kstNowParts();
    loadTrend(false);
  });

  $('trendPrev').addEventListener('click', function () {
    if (trend.loading) { return; }
    var anchor = trend.anchor || kstNowParts();
    if (!trendCanGoPrev(anchor)) { return; }
    trend.anchor = shiftTrendAnchor(anchor, trend.period, -1);
    loadTrend(false);
  });

  $('trendNext').addEventListener('click', function () {
    if (trend.loading) { return; }
    var now = kstNowParts();
    var anchor = trend.anchor || now;
    if (!trendCanGoNext(trend.period, anchor, now)) { return; }
    trend.anchor = shiftTrendAnchor(anchor, trend.period, 1);
    loadTrend(false);
  });

  $('trendRefresh').addEventListener('click', function () { loadTrend(true); });

  $('trendSnapshotClear').addEventListener('click', function () {
    var site = findSite(state.activeSiteId);
    if (!site) { return; }
    if (!window.confirm('이 발전소의 조회 누적 기록을 지울까요?')) { return; }
    clearTrendSnapshots(site);
    renderSnapshotTrend(site);
  });

  /* ---------------------------- 내 발전소 목록 (상단 헤더 · 개별 카드 요약) ---------------------------- */

  function siteSummaryFromKaco(result) {
    var st = result.status || {};
    var yd = result.yield || {};
    var level = Number(st.fault_level || 0);
    return {
      powerKw: isNum(st.pv_power_kw) ? Number(st.pv_power_kw) : null,
      todayKwh: isNum(yd.today_kwh) ? Number(yd.today_kwh) : null,
      totalKwh: isNum(yd.total_kwh) ? Number(yd.total_kwh) : null,
      kind: level >= 2 ? 'bad' : (level === 1 ? 'warn' : 'good'),
      statusText: level >= 2 ? '고장' : (level === 1 ? '주의' : '정상')
    };
  }

  function siteSummaryFromSma(result) {
    var overviewResult = result.overviewResult || {};
    var channels = smaChannels(overviewResult.overview);
    var powerKw = smaToKw(smaChannelByMeta(channels, ['GriPwr', 'Pac']));
    var todayKwh = smaToKwh(smaChannelByMeta(channels, ['GriEgyTdy', 'E-Tdy']));
    var totalKwh = smaToKwh(smaChannelByMeta(channels, ['GriEgyTot', 'E-Total']));
    var statusValue = (smaChannelByMeta(channels, ['OpStt']) || {}).value || '';
    var message = (smaChannelByMeta(channels, ['Msg']) || {}).value || '';
    var st = smaStatusText({ powerKw: powerKw, todayKwh: todayKwh, totalKwh: totalKwh, status: statusValue, message: message });
    var kind = 'warn';
    var text = '대기';
    if (st.cls === 'good') { kind = 'good'; text = '정상'; }
    else if (st.text === '이상') { kind = 'bad'; text = '고장'; }
    else if (st.text === '정지') { kind = 'warn'; text = '정지'; }
    else if (st.text === '메시지 있음') { kind = 'warn'; text = '주의'; }
    return { powerKw: powerKw, todayKwh: todayKwh, totalKwh: totalKwh, kind: kind, statusText: text };
  }

  function siteSummaryFromChint(result) {
    var st = result.status || {};
    var mode = Number(st.mode || 0);
    var isFault = (mode & 0x8000) !== 0;
    var isCheck = (mode & 0x4000) !== 0;
    return {
      powerKw: isNum(st.pacKw) ? Number(st.pacKw) : null,
      todayKwh: isNum(st.dailyKwh) ? Number(st.dailyKwh) : null,
      totalKwh: isNum(st.totalKwh) ? Number(st.totalKwh) : null,
      kind: isFault ? 'bad' : (isCheck ? 'warn' : 'good'),
      statusText: isFault ? '고장' : (isCheck ? '주의' : '정상')
    };
  }

  function siteSummaryFromRems(site, result) {
    var st = result.status || {};
    var daily = remsDailyUpdate(site, st);
    var isFault = !!st.isFault;
    var isOperating = st.isOperating !== false;
    return {
      powerKw: isNum(st.outputPowerKw) ? Number(st.outputPowerKw) : null,
      todayKwh: isNum(daily.dailyKwh) ? Number(daily.dailyKwh) : null,
      totalKwh: isNum(st.totalKwh) ? Number(st.totalKwh) : null,
      kind: isFault ? 'bad' : (isOperating ? 'good' : 'warn'),
      statusText: isFault ? '고장' : (isOperating ? '정상' : '대기')
    };
  }

  async function fetchSiteSummary(site, force) {
    if (site.type === 'sma_webbox') {
      var smaBase = { type: 'sma_webbox', host: site.host, port: site.port, password: site.password || '' };
      if (force) { smaBase.force = true; }
      var overviewMap = await api('/api/solarview/query', { method: 'POST', body: Object.assign({}, smaBase, { proc: 'GetPlantOverview' }) });
      return siteSummaryFromSma({ overviewResult: overviewMap.result || {} });
    }
    if (site.type === 'hyundaiChint') {
      var chintBody = {
        type: 'hyundaiChint', host: site.host, port: site.port,
        unitId: site.unitId || 1, modbusTransport: site.modbusTransport || 'rtuOverTcp'
      };
      if (force) { chintBody.force = true; }
      var chintRes = await api('/api/solarview/query', { method: 'POST', body: chintBody });
      return siteSummaryFromChint({ status: chintRes.status || {} });
    }
    if (site.type === 'rems') {
      var remsBody = { type: 'rems', host: site.host, port: site.port, stationId: site.unitId || 1 };
      if (force) { remsBody.force = true; }
      var remsRes = await api('/api/solarview/query', { method: 'POST', body: remsBody });
      return siteSummaryFromRems(site, { status: remsRes.status || {} });
    }
    var kacoBase = { type: 'kaco_wms', host: site.host, port: site.port };
    if (force) { kacoBase.force = true; }
    var kacoResults = await Promise.all([
      api('/api/solarview/query', { method: 'POST', body: Object.assign({}, kacoBase, { command: 1 }) }),
      api('/api/solarview/query', { method: 'POST', body: Object.assign({}, kacoBase, { command: 100 }) })
    ]);
    return siteSummaryFromKaco({ status: kacoResults[0].status || {}, yield: kacoResults[1].yield || {} });
  }

  function renderOverview() {
    var bar = $('overviewBar');
    if (!bar) { return; }
    show(bar, true);
    var pending = 0;
    state.sites.forEach(function (site) {
      var s = siteSummaries[site.id];
      if (!s || s.phase === 'loading') { pending += 1; }
    });
    $('overviewStatus').textContent = '등록 ' + state.sites.length + '개소' + (overview.loading ? ' · 조회 중…' : (state.sites.length ? ' · 최근 조회 ' + kstTimeString() : ''));
    $('overviewRefresh').disabled = !!overview.loading || !state.sites.length;
    show($('siteOverviewGrid'), state.sites.length > 0);
    show($('siteEmpty'), state.sites.length === 0);
    if (overview.loading) {
      setMessage($('overviewMessage'), '전체 발전소 상태를 조회하는 중… (남은 ' + pending + '개소)', 'info');
    } else {
      setMessage($('overviewMessage'), '', '');
    }
  }

  async function refreshAllSites(force) {
    var sites = state.sites.slice();
    var seq = overview.seq + 1;
    overview.seq = seq;
    overview.loading = sites.length > 0;
    siteSummaries = {};
    sites.forEach(function (site) { siteSummaries[site.id] = { phase: 'loading' }; });
    renderOverview();
    renderSiteList();
    if (!sites.length) { return; }
    var nextIndex = 0;
    var CONCURRENCY = 3;
    async function worker() {
      while (nextIndex < sites.length) {
        if (seq !== overview.seq) { return; }
        var site = sites[nextIndex];
        nextIndex += 1;
        try {
          var summary = await fetchSiteSummary(site, force);
          if (seq !== overview.seq) { return; }
          siteSummaries[site.id] = Object.assign({ phase: 'done' }, summary);
          if (site.type !== 'kaco_wms') {
            recordTrendSnapshot(site, { at: Date.now(), p: summary.powerKw, d: summary.todayKwh, t: summary.totalKwh });
          }
        } catch (e) {
          if (seq !== overview.seq) { return; }
          siteSummaries[site.id] = { phase: 'error', kind: 'error', statusText: '응답없음', error: (e && e.message) ? e.message : '조회 실패' };
        }
        renderOverview();
        renderSiteList();
      }
    }
    var workers = [];
    for (var w = 0; w < Math.min(CONCURRENCY, sites.length); w++) { workers.push(worker()); }
    await Promise.all(workers);
    if (seq !== overview.seq) { return; }
    overview.loading = false;
    renderOverview();
    renderSiteList();
    var activeSite = findSite(state.activeSiteId);
    if (activeSite && activeSite.type !== 'kaco_wms' && siteSummaries[activeSite.id] && siteSummaries[activeSite.id].phase === 'done') {
      renderSnapshotTrend(activeSite);
    }
  }

  $('overviewRefresh').addEventListener('click', function () { refreshAllSites(true); });

  /* ---------------------------- KACO WMS ---------------------------- */

  async function queryKaco(site, force) {
    var base = { type: 'kaco_wms', host: site.host, port: site.port };
    if (force) { base.force = true; }
    var results = await Promise.all([
      api('/api/solarview/query', { method: 'POST', body: Object.assign({}, base, { command: 1 }) }),
      api('/api/solarview/query', { method: 'POST', body: Object.assign({}, base, { command: 100 }) })
    ]);
    return { status: results[0].status || {}, yield: results[1].yield || {}, cached: !!results[0].cached };
  }

  function renderKaco(site, data) {
    var st = data.status || {};
    var yd = data.yield || {};
    var faultIds = Array.isArray(st.fault_ids) ? st.fault_ids : [];
    var level = Number(st.fault_level || 0);
    var statusText = level >= 2 ? '고장' : (level === 1 ? '주의' : '정상');
    var statusClass = level >= 2 ? 'bad' : (level === 1 ? 'warn' : 'good');
    setKpi(
      fmt(st.pv_power_kw, 2) + ' kW', '계통 출력 ' + fmt(st.grid_power_kw, 2) + ' kW',
      fmtKwh(yd.today_kwh, 1), '',
      fmtKwh(yd.total_kwh, 1), '',
      statusText, (st.product_info ? st.product_info : '') + (faultIds.length ? ' · 고장 코드 ' + faultIds.length + '개' : ''), statusClass
    );
    if (faultIds.length) {
      setFault('⚠ 고장 코드: ' + faultIds.join(', ') + ' · fault data ' + (st.fault_data_hex || '—'), level < 2);
    } else {
      setFault('');
    }

    var grid = detailGridNode();
    addDetail(grid, 'PV 전압', fmt(st.pv_voltage_v, 1) + ' V');
    addDetail(grid, 'PV 전류', fmt(st.pv_current_a, 1) + ' A');
    addDetail(grid, 'PV 온도', fmt(st.pv_temp_c, 1) + ' ℃');
    addDetail(grid, '일사량', fmt(st.pv_irradiation_wm2, 0) + ' W/㎡');
    addDetail(grid, '인버터 온도', fmt(st.inv_temp_c, 1) + ' ℃');
    addDetail(grid, '외기 온도', fmt(st.ambient_temp_c, 1) + ' ℃');
    addDetail(grid, 'DC 링크 전압', fmt(st.dc_link_volt, 1) + ' V');
    addDetail(grid, '계통 주파수', fmt(st.grid_freq_hz, 1) + ' Hz');
    addDetail(grid, '계통 전압 R', fmt(st.grid_volt_r, 1) + ' V');
    addDetail(grid, '계통 전압 S', fmt(st.grid_volt_s, 1) + ' V');
    addDetail(grid, '계통 전압 T', fmt(st.grid_volt_t, 1) + ' V');
    addDetail(grid, '계통 전류 R', fmt(st.grid_current_r, 1) + ' A');
    addDetail(grid, '계통 전류 S', fmt(st.grid_current_s, 1) + ' A');
    addDetail(grid, '계통 전류 T', fmt(st.grid_current_t, 1) + ' A');
    addDetail(grid, '인버터 전압 R/S/T', fmt(st.inv_volt_r, 1) + ' / ' + fmt(st.inv_volt_s, 1) + ' / ' + fmt(st.inv_volt_t, 1) + ' V');
    addDetail(grid, '인버터 전류 R/S/T', fmt(st.inv_current_r, 1) + ' / ' + fmt(st.inv_current_s, 1) + ' / ' + fmt(st.inv_current_t, 1) + ' A');
    addDetail(grid, '인버터 주파수', fmt(st.inv_freq_hz, 1) + ' Hz');
    addDetail(grid, '제품 정보', st.product_info || '—');
    addDetail(grid, 'DIO 상태', String(st.dio_status === undefined ? '—' : st.dio_status), dioText(st.dio_bits));

    renderDetailSections([{ title: '상세 수치', body: grid }]);

    var rawLines = [];
    rawLines.push('[KACO fault_data_hex] ' + (st.fault_data_hex || '(없음)'));
    rawLines.push('[fault_ids] ' + (faultIds.length ? faultIds.join(', ') : '(없음)'));
    rawLines.push('[dio_bits] ' + JSON.stringify(st.dio_bits || {}));
    rawLines.push('[yield] ' + JSON.stringify(yd));
    $('rawLog').textContent = rawLines.join('\n');
    return { at: Date.now(), p: st.pv_power_kw, d: yd.today_kwh, t: yd.total_kwh };
  }

  function dioText(bits) {
    if (!bits || typeof bits !== 'object') { return ''; }
    var on = [];
    Object.keys(bits).forEach(function (key) { if (bits[key]) { on.push(key); } });
    return on.length ? 'ON: ' + on.join(', ') : '모든 비트 0';
  }

  /* ---------------------------- SMA WebBox ---------------------------- */

  function smaChannels(list) {
    var out = [];
    if (!Array.isArray(list)) { return out; }
    list.forEach(function (item) {
      if (!item || typeof item !== 'object') { return; }
      var meta = String(item.meta === undefined || item.meta === null ? '' : item.meta).trim();
      if (!meta) { return; }
      out.push({
        meta: meta,
        name: item.name === undefined || item.name === null ? '' : String(item.name),
        value: item.value === undefined || item.value === null ? '' : String(item.value),
        unit: item.unit === undefined || item.unit === null ? '' : String(item.unit)
      });
    });
    return out;
  }

  function smaChannelByMeta(channels, metas) {
    var map = {};
    channels.forEach(function (c) { map[c.meta] = c; });
    for (var i = 0; i < metas.length; i++) {
      var c = map[metas[i]];
      if (c && c.value !== '' && c.value !== null && c.value !== undefined) { return c; }
    }
    return null;
  }

  function smaNumeric(c) {
    if (!c) { return null; }
    var text = String(c.value || '').trim().replace(',', '.');
    if (!text) { return null; }
    var n = Number(text);
    return isFinite(n) ? n : null;
  }

  function smaToKw(c) {
    var v = smaNumeric(c);
    if (v === null) { return null; }
    var unit = String((c && c.unit) || '').trim().toLowerCase();
    if (unit === 'kw') { return v; }
    if (unit === 'mw') { return v * 1000; }
    if (unit === 'gw') { return v * 1000000; }
    return v / 1000;
  }

  function smaToKwh(c) {
    var v = smaNumeric(c);
    if (v === null) { return null; }
    var unit = String((c && c.unit) || '').trim().toLowerCase();
    if (unit === 'mwh') { return v * 1000; }
    if (unit === 'gwh') { return v * 1000000; }
    if (unit === 'wh') { return v / 1000; }
    return v;
  }

  function parseSmaDevices(rawResult) {
    var out = [];
    function walk(node, parentKey) {
      if (!Array.isArray(node)) { return; }
      node.forEach(function (item) {
        if (!item || typeof item !== 'object') { return; }
        var key = String(item.key === undefined || item.key === null ? '' : item.key).trim();
        if (!key) { return; }
        var name = item.name === undefined || item.name === null ? '' : String(item.name).trim();
        var serial = item.serial === undefined || item.serial === null ? '' : String(item.serial).trim();
        var model = item.model || item.type || '';
        model = String(model || '').trim();
        var colon = key.indexOf(':');
        if (colon > 0) {
          if (!model) { model = key.slice(0, colon).trim(); }
          if (!serial) { serial = key.slice(colon + 1).trim(); }
        }
        out.push({ key: key, name: name, serial: serial, model: model, parentKey: parentKey });
        walk(item.children, key);
      });
    }
    walk(rawResult && rawResult.devices, '');
    return out;
  }

  function smaStatusText(overview) {
    var msg = String(overview.message || '').trim().toLowerCase();
    var st = String(overview.status || '').trim().toLowerCase();
    if (msg && msg !== 'ok' && msg !== 'none' && msg !== 'null') { return { text: '메시지 있음', cls: 'warn' }; }
    if (st.indexOf('error') >= 0 || st.indexOf('fault') >= 0 || st.indexOf('fehler') >= 0 || st.indexOf('stör') >= 0 || st.indexOf('stoer') >= 0) {
      return { text: '이상', cls: 'warn' };
    }
    if ((overview.powerKw || 0) > 0.05) { return { text: '발전 중', cls: 'good' }; }
    if (st) {
      var tokens = st.split(/[,\s]+/).filter(function (t) { return !!t; });
      for (var i = 0; i < tokens.length; i++) {
        if (['off', 'stop', 'stopp', 'aus', 'night', 'nacht'].indexOf(tokens[i]) >= 0) {
          return { text: '정지', cls: 'warn' };
        }
      }
    }
    return { text: '대기', cls: '' };
  }

  async function querySma(site, force) {
    var base = { type: 'sma_webbox', host: site.host, port: site.port, password: site.password || '' };
    if (force) { base.force = true; }
    var overviewMap = await api('/api/solarview/query', { method: 'POST', body: Object.assign({}, base, { proc: 'GetPlantOverview' }) });
    var devicesMap = await api('/api/solarview/query', { method: 'POST', body: Object.assign({}, base, { proc: 'GetDevices' }) });
    var devices = parseSmaDevices(devicesMap.result);
    var processMap = null;
    if (devices.length) {
      var devParams = devices.slice(0, 50).map(function (d) { return { key: d.key, channels: null }; });
      processMap = await api('/api/solarview/query', { method: 'POST', body: Object.assign({}, base, { proc: 'GetProcessData', params: { devices: devParams } }) });
    }
    return {
      overviewResult: (overviewMap && overviewMap.result) || {},
      devices: devices,
      processResult: (processMap && processMap.result) || null,
      rawMaps: { overview: overviewMap, devices: devicesMap, processData: processMap },
      cached: !!overviewMap.cached
    };
  }

  function renderSma(site, data) {
    var overviewResult = data.overviewResult || {};
    var channels = smaChannels(overviewResult.overview);
    var powerKw = smaToKw(smaChannelByMeta(channels, ['GriPwr', 'Pac']));
    var todayKwh = smaToKwh(smaChannelByMeta(channels, ['GriEgyTdy', 'E-Tdy']));
    var totalKwh = smaToKwh(smaChannelByMeta(channels, ['GriEgyTot', 'E-Total']));
    var ov = {
      powerKw: powerKw,
      todayKwh: todayKwh,
      totalKwh: totalKwh,
      status: (smaChannelByMeta(channels, ['OpStt']) || {}).value || '',
      message: (smaChannelByMeta(channels, ['Msg']) || {}).value || ''
    };
    var st = smaStatusText(ov);
    var statusSubParts = [];
    if (ov.status) { statusSubParts.push('OpStt: ' + ov.status); }
    if (ov.message) { statusSubParts.push('Msg: ' + ov.message); }
    setKpi(
      fmt(powerKw, 2) + ' kW', 'GriPwr / Pac',
      fmtKwh(todayKwh, 1), '',
      fmtKwh(totalKwh, 1), '',
      st.text, statusSubParts.length ? statusSubParts.join(' · ') : 'WebBox 메시지 없음', st.cls
    );
    if (String(ov.message || '').trim() && String(ov.message).trim().toLowerCase() !== 'ok') {
      setFault('⚠ WebBox 메시지: ' + ov.message, true);
    } else {
      setFault('');
    }

    var sections = [];
    var grid = detailGridNode();
    addDetail(grid, 'WebBox OpStt', ov.status || '—');
    addDetail(grid, 'WebBox Msg', ov.message || '—');
    addDetail(grid, '등록 장치 수', String(data.devices.length));
    sections.push({ title: '플랜트 개요', body: grid });

    if (data.processResult && Array.isArray(data.processResult.devices)) {
      var cards = el('div', 'device-grid');
      var deviceByKey = {};
      data.devices.forEach(function (d) { deviceByKey[d.key] = d; });
      data.processResult.devices.forEach(function (item) {
        if (!item || typeof item !== 'object') { return; }
        var key = String(item.key || '');
        var dev = deviceByKey[key] || { key: key, name: '', serial: '', model: '' };
        var chs = smaChannels(item.channels);
        var m = function (metas) { return smaChannelByMeta(chs, metas); };
        var num = function (metas) { return smaNumeric(m(metas)); };
        var card = el('div', 'device-card');
        var head = el('div', 'device-name');
        var displayName = dev.name || dev.model || key;
        head.appendChild(el('span', '', displayName));
        var rPower = smaToKw(m(['Pac', 'GriPwr', 'Pv-Pwr', 'Ppv']));
        var errRaw = (m(['Error', 'Fehler', 'Msg']) || {}).value || '';
        var errClean = String(errRaw).trim();
        var hasErr = errClean && !/^[0,\s,]+$/.test(errClean) && ['ok', 'none', 'null', '-'].indexOf(errClean.toLowerCase()) < 0;
        var label = hasErr ? '이상' : ((rPower || 0) > 0.05 ? '발전 중' : '대기');
        var badge = el('span', 'badge ' + (hasErr ? 'warn' : ((rPower || 0) > 0.05 ? 'good' : '')), label);
        head.appendChild(badge);
        card.appendChild(head);
        addDeviceRow(card, '출력', fmt(rPower, 2) + ' kW');
        addDeviceRow(card, 'AC 전압', fmt(num(['Uac', 'Uac-L1', 'Vac', 'Uac1']), 1) + ' V');
        addDeviceRow(card, 'AC 전류', fmt(num(['Iac-Ist', 'Iac', 'Iac-L1']), 2) + ' A');
        addDeviceRow(card, 'DC 전압', fmt(num(['Upv-Ist', 'Upv', 'Udc', 'DcVolt']), 1) + ' V');
        addDeviceRow(card, 'DC 전류', fmt(num(['Ipv', 'Idc', 'DcCurr']), 2) + ' A');
        addDeviceRow(card, '주파수', fmt(num(['Fac', 'Freq']), 1) + ' Hz');
        addDeviceRow(card, '금일', fmtKwh(smaToKwh(m(['E-Today', 'E-Tdy', 'EgyTdy'])), 1));
        addDeviceRow(card, '누적', fmtKwh(smaToKwh(m(['E-Total', 'EgyTot'])), 1));
        addDeviceRow(card, '상태', ((m(['Status', 'OpStt', 'OperatingStatus', 'Betriebsart']) || {}).value || '—'));
        if (errClean) { addDeviceRow(card, '오류', errClean); }
        if (dev.serial) { addDeviceRow(card, '시리얼', dev.serial); }
        if (dev.model) { addDeviceRow(card, '모델', dev.model); }
        cards.appendChild(card);
      });
      if (cards.childNodes.length) {
        sections.push({ title: '인버터별 실시간', hint: '(' + cards.childNodes.length + '대)', body: cards });
      }
    } else if (data.devices.length) {
      var devGrid = detailGridNode();
      data.devices.forEach(function (d) {
        addDetail(devGrid, d.name || d.model || d.key, d.key, d.serial ? 'S/N ' + d.serial : '');
      });
      sections.push({ title: '등록 장치', body: devGrid });
    }
    renderDetailSections(sections);

    var rawText = '';
    try {
      rawText = JSON.stringify(data.rawMaps, null, 1);
    } catch (e) { rawText = '(JSON 변환 실패)'; }
    if (rawText.length > 6000) { rawText = rawText.slice(0, 6000) + '\n... (이하 생략)'; }
    $('rawLog').textContent = rawText || '—';
    return { at: Date.now(), p: powerKw, d: todayKwh, t: totalKwh };
  }

  /* ---------------------------- HD현대 H125 (Chint CPS Modbus) ---------------------------- */

  async function queryChint(site, force) {
    var body = {
      type: 'hyundaiChint',
      host: site.host,
      port: site.port,
      unitId: site.unitId || 1,
      modbusTransport: site.modbusTransport || 'rtuOverTcp'
    };
    if (force) { body.force = true; }
    var res = await api('/api/solarview/query', { method: 'POST', body: body });
    return { status: res.status || {}, cached: !!res.cached };
  }

  function renderChint(site, data) {
    var st = data.status || {};
    var mode = Number(st.mode || 0);
    var isFault = (mode & 0x8000) !== 0;
    var isCheck = (mode & 0x4000) !== 0;
    var statusText = isFault ? '고장' : (st.modeLabel || '—');
    var statusClass = isFault ? 'bad' : (isCheck ? 'warn' : 'good');
    setKpi(
      fmt(st.pacKw, 2) + ' kW', 'DC ' + fmt(st.pdcKw, 2) + ' kW · 효율 ' + fmt(st.effPct, 1) + '%',
      fmtKwh(st.dailyKwh, 1), '',
      fmtKwh(st.totalKwh, 1), '',
      statusText, (st.modeHex || '') + (isFault ? ' · 고장 플래그' : ' · ' + (st.modeLabel || '')), statusClass
    );
    if (isFault) {
      var labels = Array.isArray(st.modeLabels) ? st.modeLabels : [];
      setFault('⚠ 고장 상태 (' + (st.modeHex || '') + '): ' + (labels.length ? labels.join(', ') : '고장 플래그가 켜져 있습니다.'), false);
    } else if (isCheck) {
      var labels2 = Array.isArray(st.modeLabels) ? st.modeLabels : [];
      setFault('상태 확인 필요 (' + (st.modeHex || '') + '): ' + (labels2.length ? labels2.join(', ') : st.modeLabel || ''), true);
    } else {
      setFault('');
    }

    var grid = detailGridNode();
    addDetail(grid, 'AC 출력 (Pac)', fmt(st.pacKw, 2) + ' kW');
    addDetail(grid, 'DC 입력 (Pdc)', fmt(st.pdcKw, 2) + ' kW');
    addDetail(grid, '효율', fmt(st.effPct, 1) + ' %');
    addDetail(grid, '금일 발전량', fmt(st.dailyKwh, 1) + ' kWh');
    addDetail(grid, '누적 발전량', fmt(st.totalKwh, 1) + ' kWh');
    addDetail(grid, '계통 주파수', fmt(st.freqHz, 1) + ' Hz');
    addDetail(grid, '역률 (PF)', fmt(st.pf, 3));
    addDetail(grid, '피상전력 (Sac)', fmt(st.sacKva, 1) + ' kVA');
    addDetail(grid, '무효전력 (Qac)', fmt(st.qacKvar, 1) + ' kVAR');
    addDetail(grid, '최대 출력 (Pmax)', fmt(st.pmaxKw, 1) + ' kW');
    addDetail(grid, '운전 시간', fmt(st.runMin, 0) + ' 분');
    addDetail(grid, '선간전압 Uab', fmt(st.uab, 1) + ' V');
    addDetail(grid, '선간전압 Ubc', fmt(st.ubc, 1) + ' V');
    addDetail(grid, '선간전압 Uca', fmt(st.uca, 1) + ' V');
    addDetail(grid, '상전류 Ia', fmt(st.ia, 1) + ' A');
    addDetail(grid, '상전류 Ib', fmt(st.ib, 1) + ' A');
    addDetail(grid, '상전류 Ic', fmt(st.ic, 1) + ' A');
    addDetail(grid, '방열판 온도', fmt(st.moduleTemp, 1) + ' ℃');
    addDetail(grid, '내부 온도', fmt(st.ambientTemp, 1) + ' ℃');
    addDetail(grid, '운전 모드', (st.modeLabel || '—') + ' (' + (st.modeHex || '—') + ')', (st.modeLabels || []).join(', '));
    addDetail(grid, '모델', st.model || site.model || '—');
    addDetail(grid, '시리얼 번호', st.serialNumber || '—');
    addDetail(grid, '전송 방식', site.modbusTransport === 'modbusTcp' ? 'Modbus TCP' : 'RTU over TCP', 'Unit ID ' + (site.unitId || 1));
    renderDetailSections([{ title: '상세 수치', body: grid }]);

    var lines = [];
    lines.push('[Chint rawHex] ' + (st.rawHex || '(없음)'));
    lines.push('[mode] ' + (st.modeHex || '—') + ' · ' + (st.modeLabel || '—'));
    lines.push('[deviceType] ' + (st.deviceType === undefined ? '—' : st.deviceType));
    $('rawLog').textContent = lines.join('\n');
    return { at: Date.now(), p: st.pacKw, d: st.dailyKwh, t: st.totalKwh };
  }

  /* ---------------------------- 금비전자 / REMS ---------------------------- */

  async function queryRems(site, force) {
    var body = {
      type: 'rems',
      host: site.host,
      port: site.port,
      stationId: site.unitId || 1
    };
    if (force) { body.force = true; }
    var res = await api('/api/solarview/query', { method: 'POST', body: body });
    return { status: res.status || {}, cached: !!res.cached };
  }

  function remsDailyUpdate(site, status) {
    var totalKwh = isNum(status.totalKwh) ? Number(status.totalKwh) : null;
    if (totalKwh === null) { return { dailyKwh: null, note: '' }; }
    var key = REMS_DAILY_KEY + ':' + ((state.user && state.user.username) || '') + ':' + (site.id || '');
    var today = kstDateString();
    var prev = null;
    try {
      var raw = localStorage.getItem(key);
      if (raw) { prev = JSON.parse(raw); }
    } catch (e) { prev = null; }
    var base = totalKwh;
    var note = '';
    if (!prev || !isNum(prev.baseKwh) || !isNum(prev.lastKwh)) {
      base = totalKwh;
      note = '첫 관측 기록 (기준 ' + kstTimeString() + ')';
    } else if (prev.date !== today) {
      var prevLast = Number(prev.lastKwh);
      base = prevLast <= totalKwh ? prevLast : totalKwh;
      note = '전일 마지막 관측 기준 (' + fmt(base, 1) + ' kWh)';
    } else if (totalKwh < Number(prev.baseKwh)) {
      base = totalKwh;
      note = '누적값 감소(초기화) → 기준 재설정';
    } else {
      base = Number(prev.baseKwh);
      note = '기준 ' + fmt(base, 1) + ' kWh (' + (prev.baseAt || prev.date || '') + ')';
    }
    var daily = Math.max(0, totalKwh - base);
    try {
      localStorage.setItem(key, JSON.stringify({ date: today, baseKwh: base, lastKwh: totalKwh, baseAt: today }));
    } catch (e) { /* 무시 */ }
    return { dailyKwh: daily, note: note };
  }

  function renderRems(site, data) {
    var st = data.status || {};
    var daily = remsDailyUpdate(site, st);
    var isFault = !!st.isFault;
    var isOperating = st.isOperating !== false;
    var statusText = st.statusText || (isFault ? '고장' : (isOperating ? '운전 중' : '미작동'));
    var statusClass = isFault ? 'bad' : (isOperating ? ((Number(st.outputPowerW || 0) > 0) ? 'good' : '') : 'warn');
    setKpi(
      fmt(st.outputPowerKw, 2) + ' kW', 'PV ' + fmt(st.pvPowerKw, 2) + ' kW · 효율 ' + fmt(st.efficiencyPct, 1) + '%',
      fmtKwh(daily.dailyKwh, 1), daily.note || '앱 계산(누적값 차이)',
      fmtKwh(st.totalKwh, 1), '누적 ' + fmt(st.totalKwh, 1) + ' kWh',
      statusText, st.statusSub || ('고장 비트 ' + (st.faultHex || '—')), statusClass
    );
    if (isFault) {
      var labels = Array.isArray(st.faultEventLabels) ? st.faultEventLabels : [];
      setFault('⚠ 고장 비트 ' + (st.faultHex || '—') + ': ' + (labels.length ? labels.join(', ') : (st.statusSub || '고장 상태')), false);
    } else if (!isOperating) {
      setFault('인버터 미작동 상태입니다. (' + (st.statusSub || ('고장 비트 ' + (st.faultHex || '—'))) + ')', true);
    } else {
      setFault('');
    }

    var grid = detailGridNode();
    addDetail(grid, 'PV 전압', fmt(st.pvVoltageV, 1) + ' V');
    addDetail(grid, 'PV 전류', fmt(st.pvCurrentA, 1) + ' A');
    addDetail(grid, 'PV 출력', fmt(st.pvPowerW, 0) + ' W');
    addDetail(grid, '계통 전압', fmt(st.gridVoltageV, 1) + ' V');
    addDetail(grid, '계통 전류', fmt(st.gridCurrentA, 1) + ' A');
    addDetail(grid, 'AC 출력', fmt(st.outputPowerW, 0) + ' W');
    addDetail(grid, '역률', fmt(st.powerFactorPct, 1) + ' %');
    addDetail(grid, '주파수', fmt(st.frequencyHz, 1) + ' Hz');
    addDetail(grid, '효율', fmt(st.efficiencyPct, 1) + ' %');
    addDetail(grid, '누적 발전량 (Wh)', fmt(st.totalWh, 0) + ' Wh');
    addDetail(grid, '고장 비트', (st.faultHex || '—'), (st.faultLabels || []).join(', '));
    addDetail(grid, '국번 (Station ID)', String(st.stationId === undefined ? (site.unitId || 1) : st.stationId));
    addDetail(grid, '데이터 길이', String(st.dataLength === undefined ? '—' : st.dataLength) + ' 바이트');
    addDetail(grid, '상태 상세', st.statusSub || '—');
    renderDetailSections([{ title: '상세 수치', body: grid }]);

    var lines = [];
    lines.push('[REMS frameHex] ' + (st.frameHex || '(없음)'));
    lines.push('[REMS dataHex] ' + (st.dataHex || '(없음)'));
    lines.push('[fault] ' + (st.faultHex || '—') + ' · ' + (st.faultLabels || []).join(', '));
    $('rawLog').textContent = lines.join('\n');
    return { at: Date.now(), p: st.outputPowerKw, d: daily.dailyKwh, t: st.totalKwh };
  }

  /* ---------------------------- 렌더 분기 ---------------------------- */

  function renderResult(site, result) {
    if (site.type === 'sma_webbox') {
      return renderSma(site, result);
    } else if (site.type === 'hyundaiChint') {
      return renderChint(site, result);
    } else if (site.type === 'rems') {
      return renderRems(site, result);
    }
    return renderKaco(site, result);
  }

  /* ---------------------------- PWA: 설치 안내 · 서비스 워커 ---------------------------- */

  var INSTALL_DISMISS_KEY = 'solarview_install_dismissed_v1';
  var installPromptEvent = null;

  function isStandaloneMode() {
    try {
      if (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) { return true; }
    } catch (e) { /* matchMedia 미지원 브라우저 */ }
    return window.navigator.standalone === true;
  }

  function isIosSafari() {
    var ua = (window.navigator && window.navigator.userAgent) ? window.navigator.userAgent : '';
    var iosLike = ua.indexOf('iPad') >= 0 || ua.indexOf('iPhone') >= 0 || ua.indexOf('iPod') >= 0 ||
      (ua.indexOf('Macintosh') >= 0 && Number(window.navigator.maxTouchPoints || 0) > 1);
    if (!iosLike || ua.indexOf('Safari') < 0) { return false; }
    /* iOS 의 Chrome·Firefox·Edge·Opera 와 카카오톡·네이버 등 인앱 브라우저는 제외 */
    return !/CriOS|FxiOS|EdgiOS|OPiOS|KAKAOTALK|NAVER|Instagram|FBAN|FBAV|Line/i.test(ua);
  }

  function installBannerDismissed() {
    try { return localStorage.getItem(INSTALL_DISMISS_KEY) === '1'; } catch (e) { return false; }
  }

  function dismissInstallBanner() {
    try { localStorage.setItem(INSTALL_DISMISS_KEY, '1'); } catch (e) { /* 저장소 불가 시 이번 화면만 숨김 */ }
    show($('installBanner'), false);
  }

  function showInstallBanner(mode) {
    if (!mode || isStandaloneMode() || installBannerDismissed()) { return; }
    var banner = $('installBanner');
    var action = $('installBannerAction');
    var text = $('installBannerText');
    if (!banner || !action || !text) { return; }
    if (mode === 'ios') {
      text.textContent = '아이폰: 공유(□↑) → 홈 화면에 추가';
      show(action, false);
    } else {
      text.textContent = '솔라뷰를 홈 화면에 추가해 앱처럼 사용하세요.';
      show(action, true);
    }
    show(banner, true);
  }

  function initPwa() {
    var banner = $('installBanner');
    var closeBtn = $('installBannerClose');
    var actionBtn = $('installBannerAction');
    if (closeBtn) { closeBtn.addEventListener('click', dismissInstallBanner); }
    if (actionBtn) {
      actionBtn.addEventListener('click', async function () {
        var promptEvent = installPromptEvent;
        if (!promptEvent) { return; }
        installPromptEvent = null;
        try {
          promptEvent.prompt();
          await promptEvent.userChoice;
        } catch (e) { /* 설치 취소·실패는 화면 동작에 영향 없음 */ }
        show(banner, false);
      });
    }
    window.addEventListener('beforeinstallprompt', function (event) {
      event.preventDefault();
      installPromptEvent = event;
      showInstallBanner('prompt');
    });
    window.addEventListener('appinstalled', function () {
      installPromptEvent = null;
      show(banner, false);
    });
    if (isIosSafari()) { showInstallBanner('ios'); }
    if ('serviceWorker' in navigator) {
      try {
        navigator.serviceWorker.register('/monitor/sw.js', { scope: '/monitor' }).catch(function () {
          /* 서비스 워커 등록 실패는 화면 동작에 영향 없음 */
        });
      } catch (e) { /* 등록 실패 무시 */ }
    }
  }

  /* ---------------------------- 시작 ---------------------------- */

  async function boot() {
    state.token = loadToken();
    if (!state.token) {
      showAuth('', '');
      return;
    }
    try {
      var me = await api('/api/solarview/auth/me');
      state.user = me;
      showApp();
      showOverviewView();
      await loadSites();
    } catch (e) {
      /* api() 가 401 이면 이미 로그인 화면으로 전환 */
      if (state.token) {
        saveToken('');
        showAuth((e && e.message) ? e.message : '', 'error');
      }
    }
  }

  initPwa();
  boot();
})();
</script>
</body>
</html>
"""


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
        pathname = ""
        try:
            pathname = urlsplit(self.path or "/").path
        except ValueError:
            pathname = ""
        if (
            pathname in ADMIN_POST_PATHS
            or pathname in INVERTER_POST_PATHS
            or pathname in AUTH_POST_PATHS
            or pathname in SOLARVIEW_POST_PATHS
        ):
            # 관리자 POST, 시공사 계정 인증 POST, 인버터 중계 POST, 솔라뷰 POST만 예외적으로 허용한다.
            if (
                pathname == INVERTER_QUERY_PATH
                or pathname in AUTH_POST_PATHS
                or pathname in SOLARVIEW_AUTH_POST_PATHS
                or pathname == SOLARVIEW_QUERY_PATH
            ):
                allow_methods = "POST, OPTIONS"
            elif pathname == SOLARVIEW_SITES_PATH:
                allow_methods = "GET, POST, DELETE, OPTIONS"
            else:
                allow_methods = "GET, POST, OPTIONS"
            self.send_response(204)
            for name, value in CORS_HEADERS.items():
                if name == "Access-Control-Allow-Methods":
                    value = allow_methods
                self.send_header(name, value)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._send_no_content()

    def do_GET(self):
        try:
            self._handle_get()
        except (BrokenPipeError, ConnectionResetError):
            # 클라이언트가 먼저 연결을 닫은 경우
            pass
        except Exception as exc:  # noqa: BLE001 - 마지막 안전망
            key = get_key()
            safe_log(
                "unexpected error: %s" % _error_text(exc),
                key,
                get_kepco_key(),
                get_token_secret(),
                get_admin_password(),
            )
            try:
                self._send_json({"error": "internal_error"}, 500)
            except Exception:  # noqa: BLE001
                pass

    def _allow_methods(self, pathname):
        """405 응답의 Allow 헤더 값. 웹 호스팅이 켜져 있으면 정적 파일 경로는 HEAD도 허용한다."""
        if pathname in ADMIN_POST_PATHS:
            return "POST, OPTIONS"
        if pathname in AUTH_POST_PATHS:
            return "POST, OPTIONS"
        if pathname == INVERTER_QUERY_PATH:
            return "POST, OPTIONS"
        if pathname == INVERTER_SITES_PATH:
            return "GET, POST, OPTIONS"
        if pathname in SOLARVIEW_AUTH_POST_PATHS or pathname == SOLARVIEW_QUERY_PATH:
            return "POST, OPTIONS"
        if pathname == SOLARVIEW_ME_PATH:
            return "GET, OPTIONS"
        if pathname == SOLARVIEW_SITES_PATH:
            return "GET, POST, DELETE, OPTIONS"
        if (
            find_web_dir() is not None
            and pathname != "/health"
            and not is_api_path_first_segment(pathname)
        ):
            return "GET, HEAD, OPTIONS"
        return "GET, OPTIONS"

    def _method_not_allowed(self, allow="GET, OPTIONS"):
        # 요청 본문을 읽지 않고 응답하므로, 남은 본문이 다음 요청으로 해석되지 않게 연결을 닫는다.
        self.close_connection = True
        self._send_json(
            {"error": "method_not_allowed"},
            405,
            {"Allow": allow, "Connection": "close"},
        )

    def _reject_method(self):
        try:
            pathname = urlsplit(self.path or "/").path
        except ValueError:
            pathname = ""
        self._method_not_allowed(self._allow_methods(pathname))

    def do_HEAD(self):
        try:
            self._handle_head()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # noqa: BLE001 - 마지막 안전망
            safe_log(
                "unexpected error: %s" % _error_text(exc),
                get_key(),
                get_kepco_key(),
                get_token_secret(),
                get_admin_password(),
            )
            try:
                self._send_json({"error": "internal_error"}, 500)
            except Exception:  # noqa: BLE001
                pass

    def _handle_head(self):
        raw_target = self.path or "/"
        if len(raw_target) > MAX_URL_LENGTH:
            return self._send_json({"error": "url_too_long"}, 414)
        try:
            pathname = urlsplit(raw_target).path
        except ValueError:
            return self._send_json({"error": "not_found"}, 404)

        web_dir = find_web_dir()
        # 정적 웹 파일만 HEAD를 지원한다. 기존 API 경로(/health, /req, /admin 등)는 기존대로 405.
        if web_dir is None or pathname == "/health" or is_api_path_first_segment(pathname):
            return self._method_not_allowed(self._allow_methods(pathname))

        if pathname != "/":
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
        return self._serve_static(pathname, web_dir)

    def do_POST(self):
        try:
            self._handle_post()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # noqa: BLE001 - 마지막 안전망
            safe_log(
                "unexpected error: %s" % _error_text(exc),
                get_key(),
                get_kepco_key(),
                get_token_secret(),
                get_admin_password(),
            )
            try:
                self._send_json({"error": "internal_error"}, 500)
            except Exception:  # noqa: BLE001
                pass

    def do_PUT(self):
        self._reject_method()

    def do_DELETE(self):
        try:
            pathname = urlsplit(self.path or "/").path
        except ValueError:
            pathname = ""
        if pathname == SOLARVIEW_SITES_PATH:
            try:
                return self._handle_solarview_site_delete()
            except (BrokenPipeError, ConnectionResetError):
                return None
            except Exception as exc:  # noqa: BLE001 - 마지막 안전망
                safe_log(
                    "unexpected error: %s" % _error_text(exc),
                    get_key(),
                    get_kepco_key(),
                    get_token_secret(),
                    get_admin_password(),
                )
                try:
                    self._send_json({"error": "internal_error"}, 500)
                except Exception:  # noqa: BLE001
                    pass
                return None
        self._reject_method()

    def do_PATCH(self):
        self._reject_method()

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
        if pathname == "/health":
            return self._send_json(health_payload(), 200)

        # 1-1) 웹 앱 첫 화면: 웹 빌드 폴더가 있으면 index.html, 없으면 예전처럼 동작 확인 JSON
        web_dir = find_web_dir()
        if pathname == "/":
            if web_dir is not None:
                self._record_access("/", 200)
                return self._serve_static(pathname, web_dir)
            return self._send_json(health_payload(), 200)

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

        # 이용 토큰은 접속 현황의 토큰 ID 기록에도 쓴다(원문은 저장·로그하지 않는다).
        request_token = extract_request_token(self.headers, parts.query)
        self._auth_ctx = None

        # 2-0-SV) 솔라뷰 전용 웹 앱·API (/monitor, /api/solarview/*) — 설계 앱과 분리
        if pathname == SOLARVIEW_PAGE_PATH:
            self._record_access(pathname, 200)
            return self._send_bytes(
                200,
                SOLARVIEW_PAGE_HTML,
                "text/html; charset=utf-8",
                {"Cache-Control": "no-store"},
            )
        # 솔라뷰 PWA 내장 자산(매니페스트 · 서비스 워커 · 아이콘 PNG) — 외부 파일 없이 서빙
        if pathname == SOLARVIEW_MANIFEST_PATH:
            return self._send_bytes(
                200,
                SOLARVIEW_MANIFEST_JSON,
                "application/manifest+json; charset=utf-8",
                {"Cache-Control": "no-cache"},
            )
        if pathname == SOLARVIEW_SW_PATH:
            return self._send_bytes(
                200,
                SOLARVIEW_SW_JS,
                "application/javascript; charset=utf-8",
                {"Cache-Control": "no-cache", "Service-Worker-Allowed": "/monitor"},
            )
        if pathname in SOLARVIEW_PWA_ICON_PATHS:
            return self._send_bytes(
                200,
                SOLARVIEW_PWA_ICONS[pathname],
                "image/png",
                {"Cache-Control": SOLARVIEW_PWA_ICON_CACHE_CONTROL},
            )
        if pathname == SOLARVIEW_ME_PATH:
            return self._handle_solarview_me(parts.query)
        if pathname == SOLARVIEW_SITES_PATH:
            return self._handle_solarview_sites_get(parts.query)
        if pathname in SOLARVIEW_POST_PATHS:
            return self._method_not_allowed(self._allow_methods(pathname))

        # 2-0) 시공사 계정 세션 (/api/auth/*)
        if pathname == AUTH_ME_PATH:
            return self._handle_auth_me(parts.query)
        if pathname in AUTH_POST_PATHS:
            return self._method_not_allowed(self._allow_methods(pathname))

        # 2-1) 이용 토큰 유효성 확인
        if pathname == TOKEN_CHECK_PATH:
            secret = get_token_secret()
            if not secret:
                self._record_access(pathname, 200)
                return self._send_json({"ok": True, "valid": True, "tokenRequired": False}, 200)
            token = extract_request_token(self.headers, parts.query)
            status, payload = evaluate_token(token, secret=secret)
            self._record_access(pathname, status, token=token)
            return self._send_json(payload, status)

        # 2-1b) 인버터 발전소 목록 조회 (이용 토큰별 · 계정 세션은 account:<username>)
        if pathname == INVERTER_SITES_PATH:
            denied = self._token_denied(parts.query)
            if denied is not None:
                return denied
            token = extract_request_token(self.headers, parts.query)
            key = inverter_owner_key(token, getattr(self, "_auth_ctx", None))
            try:
                sites = inverter_sites_list(key)
            except Exception:  # noqa: BLE001
                self._record_access(pathname, 500, token=token)
                return self._send_json(
                    {"ok": False, "error": "SITES_LOAD_FAILED", "message": "발전소 목록을 불러오지 못했습니다."},
                    500,
                )
            self._record_access(pathname, 200, token=token)
            return self._send_json({"ok": True, "tokenId": key, "count": len(sites), "sites": sites}, 200)

        # 2-1c) 인버터 조회는 POST 전용이다.
        if pathname == INVERTER_QUERY_PATH:
            return self._method_not_allowed(self._allow_methods(pathname))

        # 2-1d) 시장 시세 중계 (KPX 육지 SMP · REC 현물시장, 이용 토큰 인증)
        if pathname in MARKET_SMP_REC_PATHS:
            denied = self._token_denied(parts.query)
            if denied is not None:
                return denied
            market_params = dict(parse_qsl(parts.query, keep_blank_values=True))
            market_force = str(market_params.get("refresh", "")).strip().lower() in ("1", "true", "yes")
            status, payload = get_market_smp_rec(force=market_force)
            self._record_access(pathname, status, token=request_token)
            return self._send_json(payload, status)

        # 2-1e) NASA POWER 일사량 → 일발전시간 중계 (이용 토큰 인증)
        if pathname in MARKET_SOLAR_HOURS_PATHS:
            denied = self._token_denied(parts.query)
            if denied is not None:
                return denied
            market_params = dict(parse_qsl(parts.query, keep_blank_values=True))
            try:
                solar_lat = float(str(market_params.get("lat", "")).strip())
                solar_lon = float(str(market_params.get("lon", "")).strip())
            except ValueError:
                solar_lat = solar_lon = None
            if (
                solar_lat is None
                or solar_lon is None
                or not (-90.0 <= solar_lat <= 90.0)
                or not (-180.0 <= solar_lon <= 180.0)
            ):
                self._record_access(pathname, 400, token=request_token)
                return self._send_json(
                    {
                        "ok": False,
                        "error": "INVALID_COORDINATES",
                        "message": "lat·lon 좌표(위도 -90~90, 경도 -180~180)를 숫자로 입력해주세요.",
                    },
                    400,
                )
            solar_force = str(market_params.get("refresh", "")).strip().lower() in ("1", "true", "yes")
            status, payload = get_market_solar_hours(solar_lat, solar_lon, force=solar_force)
            self._record_access(pathname, status, token=request_token)
            return self._send_json(payload, status)

        # 2-2) 관리자 발급 페이지 (ADMIN_PASSWORD 미설정 시 404)
        if pathname == ADMIN_PAGE_PATH:
            if not get_admin_password():
                return self._send_json({"error": "not_found"}, 404)
            return self._send_bytes(
                200,
                ADMIN_PAGE_HTML,
                "text/html; charset=utf-8",
                {"Cache-Control": "no-store"},
            )

        # 3) 한전 선로용량 API 중계 (브이월드 키와 별개로 KEPCO_KEY를 쓴다)
        if pathname == KEPCO_PROXY_PATH:
            denied = self._token_denied(parts.query)
            if denied is not None:
                return denied
            kepco_key = get_kepco_key()
            if not kepco_key:
                self._record_access(pathname, 503, token=request_token)
                return self._send_json({"ok": False, "error": "KEPCO_KEY not configured"}, 503)
            query = build_kepco_query_string(parts.query, kepco_key)
            upstream_target = "%s?%s" % (KEPCO_UPSTREAM_PATH, query)
            # 로그에는 키가 들어가는 업스트림 주소를 찍지 않는다.
            safe_log("GET %s" % pathname, key, kepco_key)
            out_status = self._proxy(
                upstream_target,
                "",
                kepco_key,
                is_tile=False,
                origin=get_kepco_upstream_origin(),
                extra_keys=(key,),
            )
            self._record_access(pathname, out_status, token=request_token)
            return

        # 3-1) 브이월드 데이터·타일 요청은 TOKEN_SECRET 설정 시 유효한 토큰이 필요하다.
        wmts = WMTS_PATH_RE.match(pathname)
        wmts_layer_valid = bool(wmts and wmts.group(1) in WMTS_LAYERS)
        if pathname in PASSTHROUGH_PATHS or wmts_layer_valid:
            denied = self._token_denied(parts.query)
            if denied is not None:
                return denied

        # 4) 키가 아직 없을 때 원인을 알려준다 (키 값 자체는 없으므로 노출 없음)
        #    웹 빌드 폴더가 있으면 정적 파일은 VWORLD_KEY 없이도 서빙하므로 브이월드 API 경로에만 적용한다.
        is_vworld_api = bool(wmts) or pathname in PASSTHROUGH_PATHS
        if (web_dir is None or is_vworld_api) and not key:
            if is_vworld_api:
                self._record_access(pathname, 500, token=request_token)
            return self._send_json(
                {
                    "error": "VWORLD_KEY_MISSING",
                    "message": "VWORLD_KEY 환경변수가 설정되지 않았습니다.",
                },
                500,
            )

        domain = resolve_domain(self.headers.get("Host"), get_configured_domain())

        # 5) WMTS 타일: /req/wmts/1.0.0/{layer}/{z}/{y}/{x}.{ext}
        if wmts:
            layer, z, y, x, ext = wmts.groups()
            if layer not in WMTS_LAYERS:
                self._record_access(pathname, 404, token=request_token)
                return self._send_json({"error": "not_found"}, 404)
            tile_query = "?domain=%s" % quote(domain, safe="") if domain else ""
            upstream_target = (
                "/req/wmts/1.0.0/%s/%s/%s/%s/%s.%s%s"
                % (quote(key, safe=""), layer, z, y, x, ext, tile_query)
            )
            # 로그에는 키가 들어가는 업스트림 주소를 찍지 않는다.
            safe_log("GET %s (wmts %s)" % (pathname, layer), key)
            out_status = self._proxy(upstream_target, domain, key, is_tile=True)
            self._record_access(pathname, out_status, token=request_token)
            return

        # 6) 지오코딩 / 데이터 / 토지대장
        if pathname in PASSTHROUGH_PATHS:
            query = build_query_string(parts.query, key, domain)
            upstream_target = "%s?%s" % (pathname, query)
            safe_log("GET %s" % pathname, key)
            out_status = self._proxy(upstream_target, domain, key, is_tile=False)
            self._record_access(pathname, out_status, token=request_token)
            return

        # 7) 웹 앱 정적 파일 (기존 API 경로가 아닌 나머지 경로, 웹 빌드 폴더가 있을 때)
        if web_dir is not None:
            return self._serve_static(pathname, web_dir)

        return self._send_json({"error": "not_found"}, 404)

    # --- 정적 웹 앱 서빙 ----------------------------------------------------

    def _serve_static(self, pathname, web_dir):
        """웹 빌드 폴더(web_dir) 안의 정적 파일을 서빙한다. 폴더 바깥은 절대 내주지 않는다."""
        try:
            decoded = unquote(pathname or "/", errors="strict")
        except (UnicodeDecodeError, ValueError):
            return self._send_json({"error": "not_found"}, 404)
        if "\x00" in decoded or "\\" in decoded:
            return self._send_json({"error": "not_found"}, 404)

        base = Path(os.path.realpath(web_dir))
        rel = decoded.lstrip("/")
        segments = [segment for segment in rel.split("/") if segment not in ("", ".")]
        # .. 경로 탈출 시도는 즉시 막는다(해석 전에 거절).
        if any(segment == ".." for segment in segments):
            return self._send_json({"error": "forbidden"}, 403)
        # 숨김 파일(.env, .git 등)은 정적 파일로 내주지 않는다.
        if any(segment.startswith(".") for segment in segments):
            return self._send_json({"error": "not_found"}, 404)

        default_index = base / "index.html"
        if not segments:
            return self._send_static_file(default_index, base)

        try:
            resolved = (base.joinpath(*segments)).resolve()
        except (OSError, RuntimeError):
            return self._send_json({"error": "not_found"}, 404)

        # Path.resolve() 결과가 웹 디렉토리 바깥이면(바깥을 가리키는 심볼릭 링크 등) 차단한다.
        try:
            resolved.relative_to(base)
        except ValueError:
            return self._send_json({"error": "forbidden"}, 403)

        if resolved.is_dir():
            index_in_dir = _resolve_inside(base, resolved / "index.html")
            if index_in_dir is not None and index_in_dir.is_file():
                return self._send_static_file(index_in_dir, base)
        elif resolved.is_file():
            return self._send_static_file(resolved, base)

        # 콘텐츠가 없는 경로: 기존 API 경로는 404 JSON 유지, 확장자 없는 경로는 SPA 폴백(index.html),
        # 확장자가 있는 파일이 없으면 404.
        if is_api_path_first_segment(pathname):
            return self._send_json({"error": "not_found"}, 404)
        if not os.path.splitext(segments[-1])[1]:
            return self._send_static_file(default_index, base)
        return self._send_json({"error": "not_found"}, 404)

    def _send_static_file(self, file_path, base):
        resolved = _resolve_inside(base, file_path)
        if resolved is None:
            return self._send_json({"error": "forbidden"}, 403)
        try:
            handle = open(resolved, "rb")
        except OSError:
            return self._send_json({"error": "not_found"}, 404)
        with handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                return self._send_json({"error": "not_found"}, 404)
            self.send_response(200)
            for name, value in CORS_HEADERS.items():
                self.send_header(name, value)
            self.send_header("Content-Type", static_content_type(resolved))
            self.send_header("Content-Length", str(info.st_size))
            self.send_header("Cache-Control", static_cache_control(resolved))
            self.send_header("Last-Modified", formatdate(info.st_mtime, usegmt=True))
            self.end_headers()
            if self.command != "HEAD":
                shutil.copyfileobj(handle, self.wfile)

    def _record_access(self, pathname, status, token="", ip=None):
        """접속 현황에 요청 1건을 기록한다. 쿼리·토큰 원문·비밀값은 넘기지 않는다."""
        if ip is None:
            ip = client_ip(self.headers, self.client_address)
        token_text = str(token or "").strip()
        ctx = getattr(self, "_auth_ctx", None) or {}
        if is_account_session_token(token_text):
            ACCESS_STATS.record(
                pathname,
                status,
                ip=ip,
                token_id=ctx.get("tokenId", ""),
                expires_at=ctx.get("expiresAt", ""),
                account=ctx.get("account", ""),
            )
            return
        token_id, expires_at = inspect_token_for_stats(token)
        ACCESS_STATS.record(
            pathname,
            status,
            ip=ip,
            token_id=token_id,
            expires_at=expires_at,
        )

    def _token_denied(self, raw_query):
        """보호된 API용 토큰 검사(일반 이용 토큰 + 시공사 계정 세션).

        통과하면 None, 실패하면 오류 응답을 보내고 True를 돌려준다.
        통과 시 self._auth_ctx 에 account/tokenId/expiresAt 를 기록한다.
        """
        secret = get_token_secret()
        if not secret:
            self._auth_ctx = None
            return None
        token = extract_request_token(self.headers, raw_query)
        status, payload, ctx = authorize_usage_token(token, secret=secret)
        self._auth_ctx = ctx if status == 200 else (ctx or {})
        if status == 200:
            return None
        try:
            pathname = urlsplit(self.path or "/").path
        except ValueError:
            pathname = ""
        self._record_access(pathname, status, token=token)
        self._send_json(payload, status)
        return True

    # --- /api/auth/* (시공사 계정 로그인·토큰 충전) --------------------------

    def _handle_auth_me(self, raw_query):
        """GET /api/auth/me — 계정 세션만 유효하면 연결 토큰 상태까지 돌려준다."""
        secret = get_token_secret()
        if not secret:
            return self._send_json(
                {
                    "ok": False,
                    "error": "TOKEN_SECRET_MISSING",
                    "message": "TOKEN_SECRET 환경변수가 설정되지 않았습니다.",
                },
                503,
            )
        token = extract_request_token(self.headers, raw_query)
        status, payload, account = verify_account_session(token, secret=secret)
        if status != 200:
            self._auth_ctx = {
                "account": normalize_account_username((account or {}).get("username"))
                if isinstance(account, dict) else "",
                "tokenId": "",
                "expiresAt": "",
            }
            return self._send_json(payload, status)
        return self._send_json(payload, 200)

    def _handle_auth_post(self, pathname):
        """POST /api/auth/login · /api/auth/redeem-token · /api/auth/register"""
        ip = client_ip(self.headers, self.client_address)
        allowed, _remaining = RATE_LIMITER.allow(ip, rate_limit_per_min())
        if not allowed:
            self.close_connection = True
            return self._send_json(
                {
                    "ok": False,
                    "error": "rate_limited",
                    "message": "요청이 너무 많습니다. 잠시 후 다시 시도해주세요.",
                },
                429,
                {"Retry-After": str(RATE_WINDOW_SEC), "Connection": "close"},
            )
        is_register = pathname in AUTH_REGISTER_PATHS
        if is_register:
            # 회원가입 도배 방지: IP당 10분에 10회
            reg_allowed, retry_after = REGISTER_RATE_LIMITER.allow(ip)
            if not reg_allowed:
                self.close_connection = True
                return self._send_json(
                    {
                        "ok": False,
                        "error": "rate_limited",
                        "message": "회원가입 시도가 너무 많습니다. 잠시 후 다시 시도해주세요.",
                    },
                    429,
                    {"Retry-After": str(retry_after), "Connection": "close"},
                )
        secret = get_token_secret()
        if not is_register and not secret:
            self.close_connection = True
            return self._send_json(
                {
                    "ok": False,
                    "error": "TOKEN_SECRET_MISSING",
                    "message": "TOKEN_SECRET 환경변수가 설정되지 않았습니다.",
                },
                503,
                {"Connection": "close"},
            )
        body_text = self._read_request_body()
        if body_text is None:
            self.close_connection = True
            return self._send_json(
                {"ok": False, "error": "BODY_TOO_LARGE", "message": "요청 본문이 너무 큽니다."},
                413,
                {"Connection": "close"},
            )
        data = self._parse_admin_body(body_text)
        if data is None:
            return self._send_json(
                {"ok": False, "error": "INVALID_REQUEST", "message": "요청 형식이 올바르지 않습니다."},
                400,
            )

        if is_register:
            # 자체 회원가입 — 토큰 없는 계정만 만든다(자동 체험 토큰 없음).
            try:
                account = account_register(data)
            except AccountError as exc:
                safe_log(
                    "POST %s refused: %s" % (pathname, exc.code),
                    secret,
                    get_admin_password(),
                    get_supabase_service_key(),
                    get_key(),
                    get_kepco_key(),
                )
                self._record_access(pathname, exc.status, ip=ip)
                return self._send_json(
                    {"ok": False, "error": exc.code, "message": exc.message}, exc.status
                )
            info = account_public_info(account, secret=secret or "")
            info["ok"] = True
            self._record_access(pathname, 201, ip=ip)
            return self._send_json(
                {
                    "ok": True,
                    "account": info,
                    "message": "회원가입이 완료되었습니다. 관리자 확인 후 이용 토큰이 발급됩니다.",
                },
                201,
            )

        if pathname == AUTH_LOGIN_PATH:
            username = normalize_account_username(data.get("username"))
            password = str(data.get("password") or "")
            if not username or not password:
                return self._send_json(
                    {"ok": False, "error": "INVALID_REQUEST", "message": "아이디와 비밀번호를 입력해주세요."},
                    400,
                )
            try:
                info = account_login(username, password, secret)
            except AccountError as exc:
                safe_log(
                    "POST /api/auth/login refused: %s" % exc.code,
                    secret,
                    get_admin_password(),
                    get_supabase_service_key(),
                    get_key(),
                    get_kepco_key(),
                )
                return self._send_json(
                    {"ok": False, "error": exc.code, "message": exc.message}, exc.status
                )
            return self._send_json(info, 200)

        # POST /api/auth/redeem-token — 계정 세션만 확인(연결 토큰이 없거나 만료됐어도 된다)
        raw_query = ""
        try:
            raw_query = urlsplit(self.path or "").query
        except ValueError:
            raw_query = ""
        token = extract_request_token(self.headers, raw_query)
        status, session_payload, account = verify_account_session(token, secret=secret)
        self._auth_ctx = {
            "account": normalize_account_username((account or {}).get("username"))
            if isinstance(account, dict) else "",
            "tokenId": "",
            "expiresAt": "",
        }
        if status != 200:
            return self._send_json(session_payload, status)
        raw_token = str(data.get("token") or "").strip()
        if not raw_token:
            return self._send_json(
                {"ok": False, "error": "TOKEN_REQUIRED", "message": "충전할 이용 토큰을 입력해주세요."},
                400,
            )
        token_status, token_payload = evaluate_token(raw_token, secret=secret)
        if token_status != 200:
            mapped_status = 400 if token_status == 401 else 403
            return self._send_json(
                {
                    "ok": False,
                    "error": token_payload.get("error", "TOKEN_INVALID"),
                    "message": token_payload.get("message", "이용 토큰이 올바르지 않습니다."),
                },
                mapped_status,
            )
        parsed = parse_token(raw_token)
        clean_token = parsed[3] if parsed else raw_token
        try:
            info = account_set_token(account.get("username"), clean_token)
        except AccountError as exc:
            return self._send_json(
                {"ok": False, "error": exc.code, "message": exc.message}, exc.status
            )
        return self._send_json(info, 200)

    # --- POST /admin/issue -------------------------------------------------

    def _handle_post(self):
        try:
            pathname = urlsplit(self.path or "/").path
        except ValueError:
            return self._send_json({"error": "not_found"}, 404)
        self._auth_ctx = None

        # 시공사 계정 인증 POST (/api/auth/login, /api/auth/redeem-token)
        if pathname in AUTH_POST_PATHS:
            return self._handle_auth_post(pathname)

        # 인버터 중계 POST (/api/inverter/query, /api/inverter/sites)
        if pathname in INVERTER_POST_PATHS:
            return self._handle_inverter_post(pathname)

        # 솔라뷰 전용 POST (/api/solarview/auth/*, /api/solarview/sites, /api/solarview/query)
        if pathname in SOLARVIEW_POST_PATHS:
            return self._handle_solarview_post(pathname)

        # 관리자 POST(/admin/issue, /admin/stats, /admin/accounts/*)만 예외 허용, 그 외 경로 POST는 기존대로 405
        if pathname not in ADMIN_POST_PATHS:
            return self._method_not_allowed(self._allow_methods(pathname))

        admin_password = get_admin_password()
        if not admin_password:
            self.close_connection = True
            return self._send_json({"error": "not_found"}, 404, {"Connection": "close"})

        ip = client_ip(self.headers, self.client_address)
        allowed, _remaining = RATE_LIMITER.allow(ip, rate_limit_per_min())
        if not allowed:
            self.close_connection = True
            return self._send_json(
                {
                    "ok": False,
                    "error": "rate_limited",
                    "message": "요청이 너무 많습니다. 잠시 후 다시 시도해주세요.",
                },
                429,
                {"Retry-After": str(RATE_WINDOW_SEC), "Connection": "close"},
            )

        body_text = self._read_request_body()
        if body_text is None:
            self.close_connection = True
            return self._send_json(
                {"ok": False, "error": "BODY_TOO_LARGE", "message": "요청 본문이 너무 큽니다."},
                413,
                {"Connection": "close"},
            )

        data = self._parse_admin_body(body_text)
        if data is None:
            return self._send_json(
                {"ok": False, "error": "INVALID_REQUEST", "message": "요청 형식이 올바르지 않습니다."},
                400,
            )

        # 시공사 계정 관리 API (/admin/accounts/*). 관리자 비밀번호는 adminPassword 또는
        # X-Admin-Password 헤더(log 목록·삭제는 기존 호환으로 password 도 허용)로 받는다.
        if pathname in ADMIN_ACCOUNTS_PATHS:
            return self._handle_admin_accounts_post(pathname, data, admin_password)
        if pathname in ADMIN_SOLARVIEW_PATHS:
            return self._handle_admin_solarview_post(pathname, data, admin_password)

        password = str(data.get("password", "") or "")
        if not password or not hmac.compare_digest(password, admin_password):
            safe_log(
                "POST %s refused: invalid password" % pathname,
                get_token_secret(),
                admin_password,
                get_key(),
                get_kepco_key(),
            )
            return self._send_json(
                {"ok": False, "error": "INVALID_PASSWORD", "message": "관리자 비밀번호가 올바르지 않습니다."},
                401,
            )

        # 관리자 비밀번호를 확인한 경우에만 접속 현황을 돌려준다(메모리 기록, 토큰 원문 없음).
        if pathname == ADMIN_STATS_PATH:
            return self._send_json(ACCESS_STATS.snapshot(), 200)

        secret = get_token_secret()
        if not secret:
            return self._send_json(
                {
                    "ok": False,
                    "error": "TOKEN_SECRET_MISSING",
                    "message": "TOKEN_SECRET 환경변수가 설정되지 않아 토큰을 발급할 수 없습니다.",
                },
                503,
            )

        today = today_kst()
        raw_expires = data.get("expiresAt", data.get("expires_at"))
        raw_days = data.get("days")
        expiry_date = None
        days_value = None
        if raw_expires is not None and str(raw_expires).strip():
            text_date = str(raw_expires).strip().replace(".", "-").replace("/", "-")
            try:
                if re.fullmatch(r"\d{8}", text_date):
                    expiry_date = datetime.strptime(text_date, "%Y%m%d").date()
                else:
                    expiry_date = datetime.strptime(text_date, "%Y-%m-%d").date()
            except ValueError:
                return self._send_json(
                    {
                        "ok": False,
                        "error": "INVALID_EXPIRES_AT",
                        "message": "만료일 형식이 올바르지 않습니다. (예: 2027-01-19)",
                    },
                    400,
                )
            if expiry_date < today:
                return self._send_json(
                    {
                        "ok": False,
                        "error": "INVALID_EXPIRES_AT",
                        "message": "만료일은 오늘(KST) 이후 날짜여야 합니다.",
                    },
                    400,
                )
            days_value = (expiry_date - today).days
        elif raw_days is not None and str(raw_days).strip():
            try:
                days_value = int(str(raw_days).strip())
            except ValueError:
                return self._send_json(
                    {
                        "ok": False,
                        "error": "INVALID_DAYS",
                        "message": "기간(일)은 1 이상의 숫자여야 합니다.",
                    },
                    400,
                )
            if days_value < 1 or days_value > MAX_TOKEN_DAYS:
                return self._send_json(
                    {
                        "ok": False,
                        "error": "INVALID_DAYS",
                        "message": "기간(일)은 1일 이상 %d일 이하여야 합니다." % MAX_TOKEN_DAYS,
                    },
                    400,
                )
            expiry_date = today + timedelta(days=days_value)
        else:
            return self._send_json(
                {
                    "ok": False,
                    "error": "MISSING_PERIOD",
                    "message": "기간(days) 또는 만료일(expiresAt)을 지정해주세요.",
                },
                400,
            )

        token = generate_token(secret, expiry_date)
        expires_iso = format_date_iso(expiry_date)
        safe_log(
            "POST /admin/issue issued expires=%s" % expires_iso,
            secret,
            admin_password,
            get_key(),
            get_kepco_key(),
        )
        return self._send_json(
            {
                "ok": True,
                "token": token,
                "expiresAt": expires_iso,
                "daysLeft": days_value,
                "days": days_value,
            },
            200,
        )

    def _handle_admin_accounts_post(self, pathname, data, admin_password):
        """POST /admin/accounts/(list|create|update|delete) — 관리자 비밀번호 필수."""
        data = dict(data)
        provided = (self.headers.get("X-Admin-Password") or "").strip()
        if not provided:
            for key in ("adminPassword", "admin_password", "adminPw", "admin_pw"):
                if str(data.get(key) or "").strip():
                    provided = str(data.get(key)).strip()
                    break
        if not provided and pathname in (ADMIN_ACCOUNTS_LIST_PATH, ADMIN_ACCOUNTS_DELETE_PATH):
            provided = str(data.get("password", "") or "").strip()
        if not provided and pathname in (ADMIN_ACCOUNTS_CREATE_PATH, ADMIN_ACCOUNTS_UPDATE_PATH):
            # 기존 관리자 API 처럼 password 자리에 관리자 비밀번호를 넣고, 계정 비밀번호를
            # accountPassword / newPassword 로 보내는 경우도 허용한다.
            alt = None
            for key in ("accountPassword", "account_password", "newPassword", "new_password"):
                if str(data.get(key) or "").strip():
                    alt = key
                    break
            raw_password = str(data.get("password", "") or "").strip()
            if alt is not None and raw_password and hmac.compare_digest(raw_password, admin_password):
                provided = raw_password
                data["password"] = str(data.get(alt)).strip()
        if not provided or not hmac.compare_digest(provided, admin_password):
            safe_log(
                "POST %s refused: invalid admin password" % pathname,
                get_token_secret(),
                admin_password,
                get_key(),
                get_kepco_key(),
            )
            return self._send_json(
                {"ok": False, "error": "INVALID_PASSWORD", "message": "관리자 비밀번호가 올바르지 않습니다."},
                401,
            )
        secret = get_token_secret()
        try:
            if pathname == ADMIN_ACCOUNTS_LIST_PATH:
                accounts = list_accounts_info(secret=secret)
                return self._send_json({"ok": True, "count": len(accounts), "accounts": accounts}, 200)
            if pathname == ADMIN_ACCOUNTS_CREATE_PATH:
                account = account_create(data)
                info = account_public_info(account, secret=secret)
                info["ok"] = True
                safe_log(
                    "POST /admin/accounts/create created username=%s" % info["username"],
                    secret, admin_password, get_key(), get_kepco_key(),
                )
                return self._send_json(info, 200)
            if pathname == ADMIN_ACCOUNTS_UPDATE_PATH:
                account = account_update(data)
                info = account_public_info(account, secret=secret)
                info["ok"] = True
                safe_log(
                    "POST /admin/accounts/update updated username=%s" % info["username"],
                    secret, admin_password, get_key(), get_kepco_key(),
                )
                return self._send_json(info, 200)
            if pathname == ADMIN_ACCOUNTS_DELETE_PATH:
                deleted = account_delete(data.get("username"))
                safe_log(
                    "POST /admin/accounts/delete deleted username=%s" % deleted,
                    secret, admin_password, get_key(), get_kepco_key(),
                )
                return self._send_json({"ok": True, "deleted": deleted}, 200)
        except AccountError as exc:
            return self._send_json(
                {"ok": False, "error": exc.code, "message": exc.message}, exc.status
            )
        return self._send_json({"ok": False, "error": "not_found"}, 404)

    def _handle_inverter_post(self, pathname):
        """POST /api/inverter/query · /api/inverter/sites (이용 토큰 인증)."""
        ip = client_ip(self.headers, self.client_address)
        allowed, _remaining = RATE_LIMITER.allow(ip, rate_limit_per_min())
        if not allowed:
            self.close_connection = True
            return self._send_json(
                {
                    "ok": False,
                    "error": "rate_limited",
                    "message": "요청이 너무 많습니다. 잠시 후 다시 시도해주세요.",
                },
                429,
                {"Retry-After": str(RATE_WINDOW_SEC), "Connection": "close"},
            )

        try:
            raw_query = urlsplit(self.path or "").query
        except ValueError:
            raw_query = ""
        token = extract_request_token(self.headers, raw_query)
        secret = get_token_secret()
        self._auth_ctx = None
        if secret:
            status, payload, ctx = authorize_usage_token(token, secret=secret)
            self._auth_ctx = ctx if status == 200 else (ctx or {})
            if status != 200:
                self.close_connection = True
                self._record_access(pathname, status, token=token, ip=ip)
                return self._send_json(payload, status, {"Connection": "close"})

        body_text = self._read_request_body(MAX_INVERTER_BODY_BYTES)
        if body_text is None:
            self.close_connection = True
            return self._send_json(
                {"ok": False, "error": "BODY_TOO_LARGE", "message": "요청 본문이 너무 큽니다."},
                413,
                {"Connection": "close"},
            )

        data = None
        if body_text.strip():
            try:
                data = json.loads(body_text)
            except ValueError:
                data = None
        if not isinstance(data, dict):
            self._record_access(pathname, 400, token=token, ip=ip)
            return self._send_json(
                {"ok": False, "error": "INVALID_REQUEST", "message": "요청 본문은 JSON 객체여야 합니다."},
                400,
            )

        try:
            if pathname == INVERTER_QUERY_PATH:
                result = inverter_query(data)
            else:
                key = inverter_owner_key(token, getattr(self, "_auth_ctx", None))
                sites = inverter_sites_save(key, data.get("sites"))
                result = {"ok": True, "tokenId": key, "count": len(sites), "sites": sites}
        except InverterRelayError as exc:
            self._record_access(pathname, exc.status, token=token, ip=ip)
            return self._send_json({"ok": False, "error": exc.code, "message": exc.message}, exc.status)
        except Exception as exc:  # noqa: BLE001 - 마지막 안전망
            safe_log(
                "inverter relay error: %s" % _error_text(exc),
                get_key(),
                get_kepco_key(),
                get_token_secret(),
                get_admin_password(),
            )
            self._record_access(pathname, 500, token=token, ip=ip)
            return self._send_json(
                {"ok": False, "error": "INVERTER_RELAY_ERROR", "message": "인버터 중계 처리 중 오류가 발생했습니다."},
                500,
            )

        self._record_access(pathname, 200, token=token, ip=ip)
        return self._send_json(result, 200)

    # --- 솔라뷰(SolarView) 전용 웹·API --------------------------------------

    def _handle_solarview_me(self, raw_query):
        """GET /api/solarview/auth/me — sv_ 세션 확인 후 회원 공개 정보."""
        token = extract_request_token(self.headers, raw_query)
        status, payload, _user = verify_solarview_session(token)
        return self._send_json(payload, status)

    def _handle_solarview_sites_get(self, raw_query):
        """GET /api/solarview/sites — 본인 솔라뷰 계정 발전소 목록."""
        token = extract_request_token(self.headers, raw_query)
        status, payload, user = verify_solarview_session(token)
        if status != 200:
            return self._send_json(payload, status)
        username = normalize_account_username(user.get("username"))
        try:
            sites = solarview_sites_list(username)
        except SolarViewError as exc:
            return self._send_json({"ok": False, "error": exc.code, "message": exc.message}, exc.status)
        return self._send_json({"ok": True, "username": username, "count": len(sites), "sites": sites}, 200)

    def _handle_solarview_site_delete(self):
        """DELETE /api/solarview/sites?id=site-xxxx — 본인 계정 발전소 1개 삭제."""
        ip = client_ip(self.headers, self.client_address)
        allowed, _remaining = RATE_LIMITER.allow(ip, rate_limit_per_min())
        if not allowed:
            self.close_connection = True
            return self._send_json(
                {
                    "ok": False,
                    "error": "rate_limited",
                    "message": "요청이 너무 많습니다. 잠시 후 다시 시도해주세요.",
                },
                429,
                {"Retry-After": str(RATE_WINDOW_SEC), "Connection": "close"},
            )
        try:
            raw_query = urlsplit(self.path or "/").query
        except ValueError:
            raw_query = ""
        status, payload, user = verify_solarview_session(extract_request_token(self.headers, raw_query))
        if status != 200:
            return self._send_json(payload, status)
        username = normalize_account_username(user.get("username"))
        params = dict(parse_qsl(raw_query, keep_blank_values=True))
        site_id = str(params.get("id") or params.get("siteId") or "").strip()
        if not site_id:
            body_text = self._read_request_body(MAX_INVERTER_BODY_BYTES)
            if body_text:
                try:
                    body_data = json.loads(body_text)
                except ValueError:
                    body_data = None
                if isinstance(body_data, dict):
                    site_id = str(body_data.get("id") or body_data.get("siteId") or "").strip()
                    if not site_id and isinstance(body_data.get("site"), dict):
                        site_id = str(body_data["site"].get("id") or "").strip()
        try:
            sites = solarview_site_delete(username, site_id)
        except SolarViewError as exc:
            return self._send_json({"ok": False, "error": exc.code, "message": exc.message}, exc.status)
        return self._send_json(
            {"ok": True, "deleted": site_id, "username": username, "count": len(sites), "sites": sites}, 200
        )

    def _handle_solarview_post(self, pathname):
        """POST /api/solarview/auth/(signup|login|logout) · /api/solarview/sites · /api/solarview/query"""
        ip = client_ip(self.headers, self.client_address)
        allowed, _remaining = RATE_LIMITER.allow(ip, rate_limit_per_min())
        if not allowed:
            self.close_connection = True
            return self._send_json(
                {
                    "ok": False,
                    "error": "rate_limited",
                    "message": "요청이 너무 많습니다. 잠시 후 다시 시도해주세요.",
                },
                429,
                {"Retry-After": str(RATE_WINDOW_SEC), "Connection": "close"},
            )

        if pathname == SOLARVIEW_SIGNUP_PATH:
            reg_allowed, retry_after = REGISTER_RATE_LIMITER.allow(ip)
            if not reg_allowed:
                self.close_connection = True
                return self._send_json(
                    {
                        "ok": False,
                        "error": "rate_limited",
                        "message": "회원가입 시도가 너무 많습니다. 잠시 후 다시 시도해주세요.",
                    },
                    429,
                    {"Retry-After": str(retry_after), "Connection": "close"},
                )

        body_text = self._read_request_body(MAX_INVERTER_BODY_BYTES)
        if body_text is None:
            self.close_connection = True
            return self._send_json(
                {"ok": False, "error": "BODY_TOO_LARGE", "message": "요청 본문이 너무 큽니다."},
                413,
                {"Connection": "close"},
            )
        data = self._parse_admin_body(body_text)
        if data is None:
            return self._send_json(
                {"ok": False, "error": "INVALID_REQUEST", "message": "요청 본문은 JSON 객체여야 합니다."},
                400,
            )

        secret = get_token_secret()

        if pathname == SOLARVIEW_SIGNUP_PATH:
            try:
                user = solarview_signup(data)
            except SolarViewError as exc:
                safe_log(
                    "POST /api/solarview/auth/signup refused: %s" % exc.code,
                    secret,
                    get_admin_password(),
                    get_supabase_service_key(),
                    get_key(),
                    get_kepco_key(),
                )
                return self._send_json({"ok": False, "error": exc.code, "message": exc.message}, exc.status)
            info = solarview_public_info(user)
            info["ok"] = True
            # 신규 가입은 승인 대기(비활성) — 세션 토큰을 발급하지 않는다(로그인에서도 403).
            return self._send_json(
                {
                    "ok": True,
                    "pendingApproval": True,
                    "user": info,
                    "message": "회원가입이 접수되었습니다. 입금 확인 및 관리자 승인 후 로그인하실 수 있습니다.",
                },
                201,
            )

        if pathname == SOLARVIEW_LOGIN_PATH:
            username = normalize_account_username(data.get("username"))
            password = str(data.get("password") or "")
            if not username or not password:
                return self._send_json(
                    {"ok": False, "error": "INVALID_REQUEST", "message": "아이디와 비밀번호를 입력해주세요."},
                    400,
                )
            if not secret:
                return self._send_json(
                    {
                        "ok": False,
                        "error": "TOKEN_SECRET_MISSING",
                        "message": "TOKEN_SECRET 환경변수가 설정되지 않았습니다.",
                    },
                    503,
                )
            try:
                info = solarview_login(username, password, secret)
            except SolarViewError as exc:
                safe_log(
                    "POST /api/solarview/auth/login refused: %s" % exc.code,
                    secret,
                    get_admin_password(),
                    get_supabase_service_key(),
                    get_key(),
                    get_kepco_key(),
                )
                return self._send_json({"ok": False, "error": exc.code, "message": exc.message}, exc.status)
            return self._send_json(info, 200)

        if pathname == SOLARVIEW_LOGOUT_PATH:
            # sv_ 세션은 서버 상태 없는 서명 토큰이라 로그아웃은 클라이언트가 토큰을 버리는 것으로 끝난다.
            return self._send_json({"ok": True, "message": "로그아웃되었습니다."}, 200)

        # 아래는 모두 솔라뷰 로그인 세션(sv_...)이 필요하다.
        try:
            raw_query = urlsplit(self.path or "").query
        except ValueError:
            raw_query = ""
        token = extract_request_token(self.headers, raw_query)
        session_status, session_payload, user = verify_solarview_session(token)
        if session_status != 200:
            return self._send_json(session_payload, session_status)
        username = normalize_account_username(user.get("username"))

        if pathname == SOLARVIEW_SITES_PATH:
            try:
                if "sites" in data:
                    sites = solarview_sites_save(username, data.get("sites"))
                elif "site" in data:
                    sites = solarview_site_upsert(username, data.get("site"))
                elif any(key in data for key in ("host", "type", "name")):
                    sites = solarview_site_upsert(username, data)
                else:
                    raise SolarViewError(
                        "INVALID_REQUEST", "저장할 발전소(site) 또는 발전소 목록(sites)이 필요합니다.", 400
                    )
            except SolarViewError as exc:
                return self._send_json({"ok": False, "error": exc.code, "message": exc.message}, exc.status)
            except InverterRelayError as exc:
                return self._send_json({"ok": False, "error": exc.code, "message": exc.message}, exc.status)
            return self._send_json({"ok": True, "username": username, "count": len(sites), "sites": sites}, 200)

        # POST /api/solarview/query — 기존 inverter_query(화이트리스트·SSRF 차단·20초 캐시) 그대로 재사용
        try:
            result = inverter_query(data)
        except InverterRelayError as exc:
            return self._send_json({"ok": False, "error": exc.code, "message": exc.message}, exc.status)
        except Exception as exc:  # noqa: BLE001 - 마지막 안전망
            safe_log(
                "solarview query error: %s" % _error_text(exc),
                get_key(),
                get_kepco_key(),
                get_token_secret(),
                get_admin_password(),
            )
            return self._send_json(
                {"ok": False, "error": "INVERTER_RELAY_ERROR", "message": "인버터 중계 처리 중 오류가 발생했습니다."},
                500,
            )
        return self._send_json(result, 200)

    def _handle_admin_solarview_post(self, pathname, data, admin_password):
        """POST /admin/solarview/(list|update|sites|sites/save|sites/delete|query|subscription|delete) — 관리자 비밀번호 필수."""
        data = dict(data)
        provided = (self.headers.get("X-Admin-Password") or "").strip()
        if not provided:
            for key in ("adminPassword", "admin_password", "adminPw", "admin_pw", "password"):
                if str(data.get(key) or "").strip():
                    provided = str(data.get(key)).strip()
                    break
        if not provided or not hmac.compare_digest(provided, admin_password):
            safe_log(
                "POST %s refused: invalid admin password" % pathname,
                get_token_secret(),
                admin_password,
                get_key(),
                get_kepco_key(),
            )
            return self._send_json(
                {"ok": False, "error": "INVALID_PASSWORD", "message": "관리자 비밀번호가 올바르지 않습니다."},
                401,
            )
        try:
            if pathname == ADMIN_SOLARVIEW_LIST_PATH:
                out = solarview_admin_user_list()
                return self._send_json({"ok": True, "count": len(out), "users": out}, 200)
            if pathname == ADMIN_SOLARVIEW_DELETE_PATH:
                # 회원 영구 삭제 — 등록 발전소·세션·만료일·동의까지 함께 삭제한다(복구 불가).
                deleted = solarview_delete_user(data.get("username"))
                out = solarview_admin_user_list()
                safe_log(
                    "POST /admin/solarview/delete username=%s" % deleted,
                    get_token_secret(),
                    admin_password,
                    get_key(),
                    get_kepco_key(),
                    get_supabase_service_key(),
                )
                return self._send_json({"ok": True, "deleted": deleted, "users": out}, 200)
            if pathname == ADMIN_SOLARVIEW_UPDATE_PATH:
                active = solarview_parse_active(data.get("active"))
                user = solarview_set_active(data.get("username"), active)
                info = solarview_public_info(user)
                info["ok"] = True
                site_count = len(solarview_sites_list(info["username"]))
                info["siteCount"] = site_count
                annual_fee = solarview_annual_fee_ex_vat(site_count)
                info["annualFeeExVat"] = annual_fee
                info["annualFeeIncVat"] = solarview_annual_fee_inc_vat(annual_fee)
                safe_log(
                    "POST /admin/solarview/update username=%s active=%s" % (info["username"], active),
                    get_token_secret(),
                    admin_password,
                    get_key(),
                    get_kepco_key(),
                    get_supabase_service_key(),
                )
                return self._send_json(info, 200)
            if pathname == ADMIN_SOLARVIEW_SUBSCRIPTION_PATH:
                # 이용 만료일 설정 — extend_year(+1년 연장) · set_date(지정 날짜) · clear(해제=무제한)
                user = solarview_set_subscription(data)
                info = solarview_public_info(user)
                site_count = len(solarview_sites_list(info["username"]))
                annual_fee = solarview_annual_fee_ex_vat(site_count)
                info["ok"] = True
                info["siteCount"] = site_count
                info["annualFeeExVat"] = annual_fee
                info["annualFeeIncVat"] = solarview_annual_fee_inc_vat(annual_fee)
                safe_log(
                    "POST /admin/solarview/subscription username=%s expiresAt=%s"
                    % (info["username"], info.get("expiresAt")),
                    get_token_secret(),
                    admin_password,
                    get_key(),
                    get_kepco_key(),
                    get_supabase_service_key(),
                )
                return self._send_json(info, 200)
            if pathname == ADMIN_SOLARVIEW_SITES_PATH:
                # 회원의 저장 발전소 목록(읽기 전용) — 목록 조회만 한다
                info, sites = solarview_admin_sites(data.get("username"))
                out = dict(info)
                out["ok"] = True
                out["count"] = len(sites)
                out["sites"] = sites
                return self._send_json(out, 200)
            if pathname in (ADMIN_SOLARVIEW_SITES_SAVE_PATH, ADMIN_SOLARVIEW_SITES_DELETE_PATH):
                # 관리자 A/S용 발전소 추가·수정(save) · 삭제(delete) — 회원 비밀번호 없이 저장
                #  · 응답은 갱신된 목록(hasPassword 포함) — WebBox 비밀번호 원문은 내려보내지 않는다.
                username = normalize_account_username(data.get("username"))
                if pathname == ADMIN_SOLARVIEW_SITES_SAVE_PATH:
                    sites = solarview_admin_site_save(username, data)
                else:
                    sites = solarview_admin_site_delete(username, data)
                info = solarview_public_info(get_solarview_user(username))
                public_sites = _admin_solarview_site_public_list(sites)
                out = dict(info)
                out["ok"] = True
                out["count"] = len(public_sites)
                out["sites"] = public_sites
                if pathname == ADMIN_SOLARVIEW_SITES_DELETE_PATH:
                    raw_site = data.get("site")
                    raw_site_id = raw_site.get("id") if isinstance(raw_site, dict) else ""
                    out["deleted"] = str(data.get("siteId") or data.get("site_id") or raw_site_id or "").strip()
                safe_log(
                    "POST %s username=%s count=%d" % (pathname, username, len(public_sites)),
                    get_token_secret(),
                    admin_password,
                    get_key(),
                    get_kepco_key(),
                    get_supabase_service_key(),
                )
                return self._send_json(out, 200)
            if pathname == ADMIN_SOLARVIEW_QUERY_PATH:
                # 저장된 발전소 1개의 실시간 조회 — 기존 inverter_query 그대로 재사용
                username = normalize_account_username(data.get("username"))
                result = solarview_admin_query(username, data)
                safe_log(
                    "POST /admin/solarview/query username=%s siteId=%s"
                    % (result.get("username"), result.get("siteId")),
                    get_token_secret(),
                    admin_password,
                    get_key(),
                    get_kepco_key(),
                    get_supabase_service_key(),
                )
                return self._send_json(result, 200)
        except SolarViewError as exc:
            return self._send_json({"ok": False, "error": exc.code, "message": exc.message}, exc.status)
        except InverterRelayError as exc:
            return self._send_json({"ok": False, "error": exc.code, "message": exc.message}, exc.status)
        except Exception as exc:  # noqa: BLE001 - 마지막 안전망
            safe_log(
                "admin solarview query error: %s" % _error_text(exc),
                get_token_secret(),
                admin_password,
                get_key(),
                get_kepco_key(),
                get_supabase_service_key(),
            )
            return self._send_json(
                {"ok": False, "error": "INVERTER_RELAY_ERROR", "message": "인버터 중계 처리 중 오류가 발생했습니다."},
                500,
            )
        return self._send_json({"ok": False, "error": "not_found"}, 404)

    def _read_request_body(self, max_bytes=MAX_ADMIN_BODY_BYTES):
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        if length < 0 or length > max_bytes:
            return None
        if length == 0:
            return ""
        raw = self.rfile.read(length)
        return raw.decode("utf-8", errors="replace")

    def _parse_admin_body(self, body_text):
        text = (body_text or "").strip()
        if not text:
            return {}
        content_type = (self.headers.get("Content-Type") or "").lower()
        if "application/json" in content_type or text.startswith("{"):
            try:
                parsed = json.loads(text)
            except ValueError:
                return None
            return parsed if isinstance(parsed, dict) else None
        try:
            return dict(parse_qsl(text, keep_blank_values=True))
        except ValueError:
            return None

    def _proxy(self, upstream_target, domain, key, is_tile, origin=None, extra_keys=()):
        mask_keys = (key,) + tuple(extra_keys) + (get_token_secret(), get_admin_password())
        try:
            status, forwarded, body, is_redirect = fetch_upstream(
                origin or UPSTREAM_ORIGIN, upstream_target, upstream_headers(domain)
            )
        except UpstreamFailure as exc:
            safe_log("upstream response too large: %s" % exc.kind, *mask_keys)
            self._send_json({"error": "upstream_too_large"}, 502)
            return 502
        except (OSError, HTTPException, ValueError) as exc:
            # 예외 메시지에 업스트림 주소(키 포함)가 섞일 수 있으므로 가린다.
            safe_log("upstream fetch error: %s" % _error_text(exc), *mask_keys)
            self._send_json({"error": "upstream_unreachable"}, 502)
            return 502

        if is_redirect:
            self._send_json({"error": "upstream_redirect"}, 502)
            return 502

        content_type = forwarded.pop("Content-Type", "") or ""

        if is_tile or not is_text_like(content_type):
            # 이미지 등 바이너리는 그대로 통과. 키가 본문에 섞일 수 없는 응답이다.
            out_type = content_type
            if not out_type:
                out_type = "application/octet-stream" if is_tile else "text/plain; charset=utf-8"
            self._send_bytes(status, body, out_type, forwarded)
            return status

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
        self._send_bytes(status, out_body, out_type, forwarded)
        return status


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
    token_secret = get_token_secret()
    admin_password = get_admin_password()
    revoked_count = len(get_revoked_tokens())
    web_dir = find_web_dir()
    log_line(
        "vworld-proxy listening on %s:%d (VWORLD_KEY %s, KEPCO_KEY %s, VWORLD_DOMAIN %s, "
        "TOKEN_SECRET %s, ADMIN_PASSWORD %s, REVOKED_TOKENS %d, WEB_DIR %s)"
        % (
            host,
            port,
            "set" if key else "NOT set",
            "set" if kepco_key else "NOT set",
            domain or "auto from Host",
            "set" if token_secret else "NOT set",
            "set" if admin_password else "NOT set",
            revoked_count,
            web_dir or "NOT found",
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
