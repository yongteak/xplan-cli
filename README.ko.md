**언어**: [English](README.md) | [한국어](README.ko.md) | [User Manual (EN)](docs/manual.md) | [사용자 매뉴얼 (KO)](docs/manual.ko.md)

# XPlanFlow CLI

**XPlanFlow** ([xplanflow.com](https://xplanflow.com), `v0.3.1`, Apache-2.0)의 공식 커맨드라인 클라이언트 겸 자체 호스팅 API 서버 단일 바이너리입니다.

`xplan`(설치 시 `xplanflow` 심링크 별칭 함께 제공)은 다음 **2가지 축(2-Pillar)** 으로 설계된 순수 Rust 네이티브 바이너리입니다.

1. **Client CLI (개발자 및 AI 코딩 에이전트용)**: **14개 최상위 커맨드 그룹**(`auth`, `workspace`, `plan`, `wbs`, `task`, `record`, `doc`, `org`, `search`, `schema`, `api`, `guide`, `doctor`, `server`)으로 정리된 직관적 구조, 저토큰 2단계 오프라인 탐색(`xplan search` -> `xplan schema`), 범용 HTTP 호출(`xplan api`), 결정론적 JSON 머신 모드(`-q` / `--json`), 번들 가이드, 사람 친화적 키(`WBS-1.2`, `TASK-12`, `RISK-3`, `INTAKE-7`, `DOC-3`)를 지원합니다.
2. **자체 호스팅 서버 운영(`xplan server`)**: SQLite WAL과 로컬 또는 S3 호환 오브젝트 스토리지를 사용하는 XPlanFlow v2 HTTP API 서버를 `xplan server {init, serve, start, stop, restart, status, logs, reload, service, db, admin, config, gc-blobs}` 명령으로 초기화 및 운영할 수 있습니다.

> **프론트엔드 번들 미포함 (`embedsFrontendDist: false`)**: 이 바이너리에는 웹 프론트엔드 정적 빌드(`dist/`)가 포함되지 않습니다. Client CLI는 오직 XPlanFlow v2 HTTP API를 통해서만 통신하며 데스크톱 로컬 `.db` 파일을 직접 열지 않습니다. 데스크톱(`.dmg` / `.exe`) 및 웹 프론트엔드 연동 방법은 [사용자 매뉴얼 (KO)](docs/manual.ko.md)을 참고하세요.

---

## 설치 방법

### Homebrew (macOS 및 Linux)

```sh
brew install yongteak/tap/xplan
```

아래 별칭 포뮬러 이름으로도 동일하게 설치됩니다(`xplan` 설치 및 `xplanflow -> xplan` 심링크 생성).

```sh
brew install yongteak/tap/xplan-cli
# 또는
brew install yongteak/tap/xplanflow
```

### 쉘 인스톨러 (macOS 및 Linux)

```sh
curl -fsSL https://raw.githubusercontent.com/yongteak/xplan-cli/main/install.sh | sh
```

OS와 CPU 아키텍처(`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`)를 자동 감지하고 `SHA256SUMS` 체크섬 검증 후 `${XPLAN_INSTALL_DIR:-$HOME/.local/bin}/xplan` 경로에 설치합니다.

다운로드나 파일 변경 없이 실행 계획만 미리 확인하려면 `--dry-run`을 사용하세요.

```sh
curl -fsSL https://raw.githubusercontent.com/yongteak/xplan-cli/main/install.sh | sh -s -- --dry-run
```

### Docker (자체 호스팅 API 서버)

`/data` 볼륨에 SQLite WAL DB와 업로드 파일을 영구 보관하는 자체 호스팅 API 서버를 바로 실행할 수 있습니다.

```sh
docker compose up -d --build
```

컨테이너 기동 후 최초 소유자(Owner) 계정을 생성합니다.

```sh
docker compose exec xplanflow xplan server admin create-owner \
  --config /data/xplanflow.toml \
  --email owner@example.com \
  --name "Admin" \
  --password "ReplaceWithStrongPassword123!" \
  --workspace "Default Workspace"
```

헬스체크 확인:

```sh
curl -fsS http://127.0.0.1:8787/api/v2/health
```

### 소스 빌드 (Cargo)

Rust `1.89` 이상이 필요합니다.

```sh
cargo install --git https://github.com/yongteak/xplan-cli --locked xplanner-cli
```

로컬 저장소에서 직접 빌드할 때:

```sh
cargo build --release --locked --bin xplan
./target/release/xplan --version
```

---

## 빠른 시작

### 1. 로그인 및 연결 진단

6자리 브라우저 승인 코드로 로그인합니다(발급 토큰은 OS 키체인에 안전하게 저장되며 디스크에 평문 저장하지 않습니다).

```sh
xplan auth login --host https://app.xplanflow.com
xplan auth whoami
xplan doctor -q
```

CI나 컨테이너 환경에서는 환경변수로 Personal Access Token을 전달합니다.

```sh
export XPLAN_API_URL="https://app.xplanflow.com"
export XPLAN_PAT="xp_pat_<token>"
xplan auth whoami -q
```

### 2. 저토큰 AI 에이전트 명령 탐색 (`search` -> `schema` -> `api`)

```sh
# 1) 의도 기반 오프라인 커맨드 검색 (< 1.5 KB JSON)
xplan search "create task" -q

# 2) 단일 커맨드의 플래그와 안전 정책 조회 (< 3 KB JSON)
xplan schema wbs import -q

# 3) 14개 핵심 그룹 요약 인덱스 확인 (< 12 KB)
xplan commands -q

# 4) 임의의 v2 HTTP 엔드포인트 직접 호출 (프로필 인증 + UUIDv7 clientOpId 자동 적용)
xplan api GET /api/v2/workspaces -q

# 기본 워크스페이스와 플랜 컨텍스트 지정
xplan workspace ls -q
xplan workspace use <workspace-ulid> -q
xplan plan ls -q
xplan plan use <plan-ulid> -q

# AI 컨텍스트 최적화된 프로젝트 브리프 조회
xplan plan brief -q
```

### 3. 안전한 일괄 변경 (`--dry-run` -> `--execute`)

일괄 쓰기 작업은 기본적으로 서버 상태 변경 없는 검증(`POST /api/v2/plans/{id}/mutations?dryRun=true`)으로 동작합니다. 결과를 확인한 뒤 `--execute`로 커밋하세요.

```sh
# WBS 계약 가이드 확인 및 안전한 임시 스테이징 경로 생성
xplan wbs guide
FILE="$(xplan wbs import-path --mkdir --name q3-roadmap -q | jq -r .path)"

# 1) 상태 변경 없이 의존성, DAG 비순환, 불변식 검증
xplan wbs import --file "$FILE" --dry-run -q

# 2) 결정론적 clientOpId 멱등성으로 원자적 반영
xplan wbs import --file "$FILE" --execute -q
```

삭제/폐기/복구 계열 커맨드(`rm`, `purge`, `trash`, `revoke`, `undo`)는 비대화형 환경에서 `--yes` 플래그가 필수입니다.

### 4. CLI로 자체 호스팅 서버 운영

```sh
# xplanflow.toml, 데이터 디렉터리, JWT 서명 키 자동 초기화
xplan server init --dir ./xplanflow-data

# 포그라운드 실행 (개발 또는 Docker/systemd용)
xplan server serve --config ./xplanflow-data/xplanflow.toml

# 백그라운드 데몬 실행 및 상태 점검
xplan server start --config ./xplanflow-data/xplanflow.toml
xplan server status --config ./xplanflow-data/xplanflow.toml
xplan server db integrity --config ./xplanflow-data/xplanflow.toml
```

리버스 프록시, 백업, 데스크톱/웹 연동 등 상세 운영 절차는 [사용자 매뉴얼 (KO)](docs/manual.ko.md) 또는 [User Manual (EN)](docs/manual.md)에서 확인할 수 있습니다.

---

## AI 코딩 에이전트 연동

`xplan`은 Claude Code, Codex, Cursor, Antigravity 같은 AI 코딩 에이전트와의 자동화를 염두에 두고 설계되었습니다.

- **공개 `llms.txt` 진입점**: [`llms.txt`](llms.txt)
- **번들 에이전트 스킬**: [`skills/xplan-cli/SKILL.md`](skills/xplan-cli/SKILL.md) (Homebrew 설치 시 `pkgshare`에도 함께 설치됩니다)
- **머신 모드 계약**: 비-TTY 환경, `CI=true`, `--json`, `-q` 플래그 시 엄격한 JSON 출력 모드로 전환됩니다.
  - 성공(`exit 0`): `stdout`에 단일 JSON 출력, `stderr` 비움
  - 실패(`exit 1`): `stdout` 비움, `stderr`에 표준 오류 객체(`{"error":{"code":...,"message":...,"hint":...}}`) 출력

---

## 보안 모델

- **Fail-Closed OS 키체인**: 대화형 `xplan auth login`은 `xp_pat_` 토큰을 OS 보안 저장소(`com.xplanflow.cli`: macOS Keychain, Windows Credential Manager, Linux Secret Service)에만 저장합니다. 키체인이 잠겨 있거나 사용할 수 없으면 `secret_store_error`를 반환하며 디스크 평문 저장으로 절대 폴백하지 않습니다.
- **데스크톱 앱 세션 격리**: CLI 토큰(`clientType="cli"`)은 데스크톱 앱(`.db`) 및 브라우저 웹 세션과 완전히 분리되어 독립적으로 발급 및 폐기됩니다.
- **단일 권한 원천**: 실효 권한은 서버에서 `RBAC ∩ PAT 스코프(read/write/admin)` 및 S4 재무 권한(`cost.view`) 기준으로 강제됩니다.

취약점 제보 및 상세 보안 정책은 [SECURITY.md](SECURITY.md)를 참고하세요.

---

## 기여 및 라이선스

기여 절차와 코드 품질 기준은 [CONTRIBUTING.md](CONTRIBUTING.md)를 참고하세요.  
이 프로젝트는 **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE), [NOTICE](NOTICE))에 따라 배포됩니다.
