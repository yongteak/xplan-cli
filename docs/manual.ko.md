**언어**: [English](manual.md) | [한국어](manual.ko.md) | [README (EN)](../README.md) | [README (KO)](../README.ko.md)

# XPlanFlow CLI 사용자 매뉴얼

버전: `0.3.1` | 라이선스: `Apache-2.0` | 공식 사이트: [xplanflow.com](https://xplanflow.com)

---

## 1. 아키텍처 개요

`xplan`(설치 시 `xplanflow` 별칭 함께 제공)은 단일 Rust 네이티브 바이너리 안에 두 가지 기능을 담고 있습니다.

1. **Client CLI**: XPlanFlow v2 HTTP 서버(`https://app.xplanflow.com` 또는 자체 호스팅 서버)와 통신합니다. 데스크톱 앱 로컬 `.db` 파일에는 절대 직접 접근하지 않습니다.
2. **자체 호스팅 서버 (`xplan server`)**: SQLite(WAL 모드)와 로컬 또는 S3 호환 오브젝트 스토리지(`local` / `s3`)를 사용하는 XPlanFlow v2 HTTP API 서버를 구동 및 관리합니다.

### 핵심 불변식: `embedsFrontendDist: false`

`xplan` 바이너리에는 웹 프론트엔드 정적 빌드(`dist/`)가 포함되지 않습니다.

- **터미널 및 AI 에이전트**: HTTPS API로 `xplan`을 직접 사용합니다.
- **데스크톱 앱 (`.dmg` / `.exe`)**: 데스크톱 온보딩에서 자체 서버 주소(`http(s)://<host>:8787`)를 연결하면 데스크톱 UI 업데이트와 무관하게 안정적으로 동작합니다.
- **웹 브라우저 접속**: Caddy 또는 Nginx 리버스 프록시 앞단에 정적 웹(`dist/`)을 배치하고 `/api/v2/*` 요청을 `:8787`로 프록시하면 CORS 설정 없이 동일 오리진으로 사용할 수 있습니다.

---

## 2. 설치 방법

### macOS 및 Linux (Homebrew)

```sh
brew install yongteak/tap/xplan
```

`yongteak/tap/xplan-cli`, `yongteak/tap/xplanflow` 별칭으로도 동일하게 설치됩니다.

업그레이드:

```sh
brew update && brew upgrade xplan
```

### macOS 및 Linux (쉘 인스톨러)

```sh
curl -fsSL https://raw.githubusercontent.com/yongteak/xplan-cli/main/install.sh | sh
```

지원 환경변수:

- `XPLAN_VERSION`: 특정 태그 지정 (예: `v0.3.1`, 기본값은 최신 릴리즈)
- `XPLAN_INSTALL_DIR`: 설치 경로 지정 (기본값 `$HOME/.local/bin`)
- `XPLAN_INSTALL_DRY_RUN=1`: 다운로드 없이 타깃 및 URL 확인만 수행

### 설치 확인

```sh
xplan --version
xplanflow --version
```

---

## 3. Client CLI 사용법

### 3.1 대화형 로그인 (개발자 PC)

```sh
# XPlanFlow 클라우드 로그인
xplan auth login --host https://app.xplanflow.com

# 자체 호스팅 서버 로그인 (별도 프로필 이름 지정)
xplan auth login --host https://plan-api.example.com --profile company

# 브라우저 없이 승인 코드 및 URL만 출력
xplan auth login --host https://app.xplanflow.com --no-browser

# 관리자(admin) PAT 스코프 요청
xplan auth login --host https://app.xplanflow.com --admin
```

현재 로그인 상태 및 연결 점검:

```sh
xplan auth whoami
xplan doctor -q
```

### 3.2 헤드리스 / CI / 컨테이너 인증

디스크에 토큰을 남기지 않고 환경변수로 `XPLAN_PAT`를 전달합니다.

```sh
export XPLAN_API_URL="https://app.xplanflow.com"
export XPLAN_PAT="xp_pat_<your_token>"
export XPLAN_WORKSPACE="<workspace_ulid>"
export XPLAN_PLAN="<plan_ulid>"
```

### 3.3 워크스페이스 및 플랜 컨텍스트 고정

매 명령마다 `--workspace`와 `--plan`을 넘기지 않으려면 프로필 기본값으로 저장합니다.

```sh
xplan workspace ls -q
xplan workspace use <workspace-ulid> -q

xplan plan ls -q
xplan plan use <plan-ulid> -q
```

민감하지 않은 프로필 메타데이터만 `~/.config/xplanflow/config.toml` (`0600`)에 저장되며, 토큰 비밀값은 OS 키체인(`com.xplanflow.cli`)에만 보관됩니다.

### 3.4 AI 에이전트 탐색 워크플로

AI 코딩 에이전트(Claude Code, Codex, Cursor, Antigravity 등)는 프롬프트 토큰을 아끼기 위해 2단계 오프라인 탐색을 권장합니다.

1. 의도 기반 명령어 검색(약 1 KB JSON):

```sh
xplan search "gate" -q
xplan search "weekly report" -q
```

2. 개별 커맨드 스키마, 플래그, 필요 PAT 스코프 조회(약 1~3 KB JSON):

```sh
xplan schema wbs import -q
xplan schema task patch -q
```

3. 기타 v2 HTTP API 직접 호출:

```sh
xplan api GET /api/v2/workspaces -q
```

### 3.5 자주 쓰는 실무 명령 예시

```sh
# 프로젝트 현황 브리프 조회
xplan plan brief -q

# WBS 및 작업 목록 조회
xplan wbs ls -q
xplan task ls -q

# 사람이 읽는 키(WBS-1.2, TASK-12, RISK-3, DOC-3)로 ID 해석
xplan plan resolve --key WBS-1.2 -q

# 안전한 WBS 일괄 가져오기 (드라이런 검증 후 커밋)
xplan wbs guide
STAGING_FILE="$(xplan wbs import-path --mkdir --name sprint-plan -q | jq -r .path)"
xplan wbs import --file "$STAGING_FILE" --dry-run -q
xplan wbs import --file "$STAGING_FILE" --execute -q
```

---

## 4. Docker로 자체 호스팅 서버 운영 (권장)

직접 데몬 설정을 손대지 않고 가장 빠르게 서버를 띄우려면 Docker Compose를 사용하세요.

### 4.1 Docker Compose 빠른 시작

```sh
docker compose up -d --build
```

로그 및 헬스체크 확인:

```sh
docker compose logs -f xplanflow
curl -fsS http://127.0.0.1:8787/api/v2/health
```

정상 응답:

```json
{"status":"ok","dbDriver":"sqlite","storageProvider":"local"}
```

### 4.2 최초 소유자(Owner) 계정 생성

컨테이너가 기동된 상태에서 한 번 실행합니다.

```sh
docker compose exec xplanflow xplan server admin create-owner \
  --config /data/xplanflow.toml \
  --email owner@example.com \
  --name "Workspace Owner" \
  --password "StrongPassword123!" \
  --workspace "Engineering"
```

출력되는 1회용 복구 키(`XPL-...`)를 안전한 비밀번호 관리자에 보관하세요.

### 4.3 컨테이너 업그레이드 및 사전 백업

모든 데이터는 `/data` 볼륨(`xplanflow_data`)에 영구 저장되며, 서버 기동 시 SQLite 마이그레이션이 자동 실행됩니다.

업그레이드 전 무중단 온라인 백업(`VACUUM INTO`):

```sh
docker compose exec xplanflow xplan server db backup \
  --config /data/xplanflow.toml \
  --out /data/backups/pre-upgrade.db
```

이미지 갱신 및 재기동:

```sh
git pull
docker compose up -d --build
```

---

## 5. 네이티브 CLI로 자체 호스팅 서버 운영

### 5.1 작업 디렉터리 초기화

```sh
mkdir -p ./xplanflow-data
xplan server init --dir ./xplanflow-data
```

생성 항목:

- `./xplanflow-data/xplanflow.toml`: 서버 설정 파일
- `./xplanflow-data/data/xplanflow.db`: SQLite WAL 데이터베이스
- `./xplanflow-data/data/uploads/`: 첨부파일 저장소
- `./xplanflow-data/data/thumbs/`: 순수 Rust 동적 썸네일 캐시
- `./xplanflow-data/data/secrets/jwt.key`: 자동 생성된 JWT 서명 키

### 5.2 주요 설정 (`xplanflow.toml`) 및 환경변수

```toml
[server]
host = "127.0.0.1"           # 컨테이너 내부 실행 시 "0.0.0.0"
port = 8787
public_base_url = "https://plan-api.example.com"
allowed_origins = ["https://plan.example.com"]
trusted_proxy_hops = 1       # 신뢰할 수 있는 리버스 프록시 뒤에서만 1 이상 지정
```

지원되는 환경변수 오버라이드:

| 환경변수 | 설정 키 | 설명 |
| :--- | :--- | :--- |
| `XPLAN_SERVER__HOST` | `server.host` | 바인드 IP 주소 |
| `XPLAN_SERVER__PORT` | `server.port` | HTTP 수신 포트 |
| `XPLAN_DATABASE__SQLITE__PATH` | `database.sqlite.path` | SQLite DB 경로 |
| `XPLAN_STORAGE__LOCAL__ROOT_DIR` | `storage.local.root_dir` | 로컬 첨부파일 경로 |
| `XPLAN_STORAGE__LOCAL__THUMB_CACHE_DIR` | `storage.local.thumb_cache_dir` | 썸네일 캐시 경로 |
| `XPLAN_JWT_SECRET` | `auth.jwt_secret_env` | JWT HMAC 시크릿 오버라이드 |

### 5.3 포그라운드 vs 백그라운드 데몬 실행

```sh
# 설정 검증
xplan server config validate --config ./xplanflow-data/xplanflow.toml

# 포그라운드 실행 (Docker, systemd, launchd 표준)
xplan server serve --config ./xplanflow-data/xplanflow.toml

# 백그라운드 데몬 제어
xplan server start --config ./xplanflow-data/xplanflow.toml
xplan server status --config ./xplanflow-data/xplanflow.toml
xplan server logs --config ./xplanflow-data/xplanflow.toml -n 100
xplan server reload --config ./xplanflow-data/xplanflow.toml
xplan server stop --config ./xplanflow-data/xplanflow.toml

# systemd / launchd 서비스 템플릿 출력
xplan server service print --target systemd --config ./xplanflow-data/xplanflow.toml
xplan server service print --target launchd --config ./xplanflow-data/xplanflow.toml
```

### 5.4 데이터베이스 점검, 백업, 정리 및 긴급 관리

```sh
# SQLite 무결성 검사
xplan server db integrity --config ./xplanflow-data/xplanflow.toml

# 운영 중 무중단 온라인 백업
xplan server db backup --config ./xplanflow-data/xplanflow.toml --out ./xplanflow-data/backups/snap.db

# Soft Delete 후 유예 기간이 지난 첨부 블롭 및 썸네일 캐시 정리
xplan server db gc-blobs --config ./xplanflow-data/xplanflow.toml --dry-run

# 복구 키 분실 시 관리자 긴급 비밀번호 재설정 (기존 세션 및 PAT 모두 폐기)
xplan server admin reset-password --config ./xplanflow-data/xplanflow.toml --email user@example.com --password "TempPassword123!"
```

---

## 6. 리버스 프록시 및 데스크톱/웹 연결

### 6.1 리버스 프록시 (HTTPS 및 웹 정적 파일)

실운영에서는 Caddy 또는 Nginx로 HTTPS를 종단하고 `127.0.0.1:8787`로 프록시하세요.

- `xplanflow.toml`에서 `trusted_proxy_hops = 1`로 설정해야 로그인 및 공유 링크 레이트 리미터가 프록시 IP가 아닌 실제 클라이언트 IP를 인식합니다.
- 웹 프론트엔드 정적 빌드(`dist/`)를 프록시 루트(`/`)에 올리고 `/api/v2/*` 및 WebSocket 요청을 `127.0.0.1:8787`로 전달하면 별도 CORS 설정 없이 동일 오리진으로 연결됩니다.

### 6.2 데스크톱(`.dmg` / `.exe`) 및 CLI 연결

- **XPlanFlow 데스크톱**: 초기 연결 화면에서 자체 호스팅 서버 주소(`https://plan-api.example.com`)를 입력해 연결합니다. 데스크톱 앱 UI 업데이트는 앱 자체 업데이터를 통해 독립적으로 반영됩니다.
- **CLI**: 별도 프로필을 생성해 서버에 바로 연결할 수 있습니다.

```sh
xplan auth login --host https://plan-api.example.com --profile selfhosted
```

---

## 7. 문제 해결

| 증상 | 원인 | 해결 방법 |
| :--- | :--- | :--- |
| `xplan auth login` 시 `secret_store_error` 발생 | OS 키체인 잠금 또는 Linux 헤드리스 환경 | 키체인을 잠금 해제하거나 `XPLAN_PAT` 환경변수 사용 |
| CI 환경에서 `auth_required` 발생 | 로그인된 프로필 또는 `XPLAN_PAT` 누락 | `XPLAN_API_URL`과 `XPLAN_PAT` 환경변수 설정 |
| `missing_context` 오류 | 기본 워크스페이스/플랜 미지정 | `--workspace` / `--plan` 지정 또는 `workspace use` / `plan use` 실행 |
| Docker에서 `/data` 쓰기 권한 오류 | 호스트 바인드 마운트 소유권 불일치 | `docker-compose.yml` 기본 네임드 볼륨 사용 또는 `chown 10001:10001 <호스트폴더>` |
| 프록시 뒤에서 레이트 리밋 오동작 | `trusted_proxy_hops = 0` 상태 | 프록시 홉 수에 맞게 `trusted_proxy_hops = 1` 이상 설정 |
