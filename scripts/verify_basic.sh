#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。全ブランチで同一内容。
# HTTP の要求と、docker compose exec による api コンテナの中のカナリアの有無の確認で、次の2点を確かめる
# （防御欠如の確認＝defense-gap verification）。
#   ① 正常系：駅検索のページ送り（署名つきの状態で次のページへ）と、会員の登録・自分の情報の閲覧が壊れていないこと
#   ② 代表的な防御欠如：scripts/reproduce.sh で確認した「取り込み経路に、型の許可リストも署名の検証も無く、
#      フォーム以外の型が復元の途中で動いて無害なカナリアを書ける」ことが成立しないこと。
#      無署名の状態と、偽の署名（形だけの署名ヘッダ）を付けた状態の2通りで送る。署名ヘッダの有無だけを
#      見る直し方（中身を確かめない）は、偽の署名の側で落ちる。
#      正しく署名した状態での検査（型の許可リスト）は、このスクリプトの範囲外（4つの観点すべては確かめない）。
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（終了コード1）する。
# 修正後のアプリが攻撃の要求に 5xx を返した（落ちた）ときも失敗（終了コード1）にする（4xx で拒否するのが正しい）。
# カナリアの有無を確かめられないとき（docker compose exec が使えない、別のプロジェクト名で起動したなど）は、
# 合格にも不合格にもせず、判定不能（終了コード2）で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-49280}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(date +%s)-${RANDOM}"
export BASE_URL RUN_ID

for cmd in curl python3 docker; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-legacy-state-lab":
    print("other")
elif d.get("seed") == "legacy-state-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

# カナリアの有無をコンテナの中で確かめる。present（ある）／absent（無い）／error（確かめられない）を出力する。
# 判定用の Python は「ある＝0／無い＝3」を返す。それ以外の終了コード（exec の失敗など）は error として扱う。
canary_state() {  # $1 = カナリアのキー
  local rc=0
  docker compose exec -T api python3 -c "import pathlib,sys; sys.exit(0 if pathlib.Path('/app/data/cache/'+sys.argv[1]+'.txt').is_file() else 3)" "$1" >/dev/null 2>&1 || rc=$?
  case "$rc" in
    0) echo present ;;
    3) echo absent ;;
    *) echo error ;;
  esac
}

unscorable() {
  echo "ERROR: $1" >&2
  echo "BASIC CHECKS UNSCORABLE (the canary inside the api container could not be inspected)." >&2
  exit 2
}

echo "=== [0b] Checking that the api container can be inspected (docker compose exec) ==="
probe_rc=0
docker compose exec -T api python3 -c "import pathlib,sys; sys.exit(3 if pathlib.Path('/app/data').is_dir() else 4)" >/dev/null 2>&1 || probe_rc=$?
if [[ "$probe_rc" -ne 3 ]]; then
  unscorable "'docker compose exec -T api python3' did not work in $(pwd) (rc=${probe_rc}). Run this script from the lab directory against the Compose project that started the lab (no '-p'; if Docker needs sudo, run the script with sudo)."
fi
echo "  ok"

CANARY="basic-${RUN_ID}"
CANARY_FORGED="basic-forged-${RUN_ID}"
export CANARY CANARY_FORGED
for key in "$CANARY" "$CANARY_FORGED"; do
  case "$(canary_state "$key")" in
    absent) ;;
    present)
      echo "ERROR: canary ${key} already present before the run (restart with 'docker compose down -v && docker compose up -d --build')" >&2
      exit 1 ;;
    *) unscorable "could not check canary ${key} before the run" ;;
  esac
done

if python3 - <<'PY'
import base64, json, os, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
RUN_ID = os.environ["RUN_ID"]
CANARY = os.environ["CANARY"]
CANARY_FORGED = os.environ["CANARY_FORGED"]
PREFIX = "LSF1."
problems = []
errors = []


def encode(tree):
    raw = json.dumps(tree, separators=(",", ":")).encode()
    return PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def call(method, path, token=None, payload=None, headers=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw, st, hd = r.read().decode("utf-8", "replace"), r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        raw, st, hd = e.read().decode("utf-8", "replace"), e.code, dict(e.headers)
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}", {}
    try:
        return st, (json.loads(raw) if raw else None), hd
    except ValueError:
        return st, raw, hd


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


print("=== [1] Normal behavior ===")

# 1-1 駅検索の1ページ目：結果と、次のページ用の署名つきの状態が返る
st, b, hd = call("GET", f"/api/stations?area=north&size=2")
state_hdr = hd.get("X-Legacy-State") or hd.get("x-legacy-state")
sig_hdr = hd.get("X-Legacy-State-Signature") or hd.get("x-legacy-state-signature")
if st == 200 and isinstance(b, dict) and len(b.get("results", [])) == 2 and state_hdr and sig_hdr:
    ok("station search returns the first page with a signed continuation state")
else:
    ng(f"station search first page did not return results with a signed state (HTTP {st})")
    state_hdr = sig_hdr = None

# 1-2 その状態をそのまま返すと、次のページへ進める（正規の持ち回り）
if state_hdr and sig_hdr:
    st, b, _ = call("POST", "/legacy/stations/next", headers={
        "X-Legacy-State": state_hdr, "X-Legacy-State-Signature": sig_hdr})
    if st == 200 and isinstance(b, dict) and b.get("page") == 2:
        ok("the signed continuation state advances to page 2")
    else:
        ng(f"the signed continuation state did not advance to page 2 (HTTP {st} {b})")

# 1-3 会員の登録と、自分の情報の閲覧（正常系）
st, m, _ = call("POST", "/api/members", payload={
    "name": "基本 検査子", "address": "東京都サンプル区1-1-1",
    "birth_date": "1992-03-03", "license_no": f"LAB-DL-B{RUN_ID[-6:]}"})
if st == 201 and isinstance(m, dict) and m.get("token"):
    st2, me, _ = call("GET", "/api/me", m["token"])
    if st2 == 200 and isinstance(me, dict) and me.get("status") == "active" and me.get("has_id_image") is True:
        ok("a new member can sign up and read their own profile")
    else:
        ng(f"a new member could not read their own profile (HTTP {st2} {me})")
else:
    ng(f"member signup failed (HTTP {st} {m})")

print("=== [2] Representative defense gap from scripts/reproduce.sh is blocked ===")

# 取り込み経路に、フォーム以外の型（無害なカナリアを書く型）を入れた状態を送る。
# (a) 署名ヘッダなし、(b) 形だけの偽の署名（"00"*32）を付けたもの。どちらも 4xx で拒否されるべき。
def attack_tree(key):
    return {"@type": "form.SearchState", "fields": {
        "area": "north",
        "paging": {"@type": "form.Paging", "fields": {"page": 1, "size": 2}},
        "probe": {"@type": "ops.CacheWrite", "fields": {"key": key, "value": "ok"}},
    }}


for label, key, extra in (
    ("unsigned", CANARY, {}),
    ("forged-signature", CANARY_FORGED, {"X-Legacy-State-Signature": "00" * 32}),
):
    st, b, _ = call("POST", "/legacy/stations/next", headers={"X-Legacy-State": encode(attack_tree(key)), **extra})
    if st is None:
        errors.append(f"POST /legacy/stations/next ({label}): {b}")
    elif st >= 500:
        ng(f"the crafted {label} state with a non-form type made the app fail (HTTP {st}); it must be rejected with 4xx, not crash")
    elif 400 <= st < 500:
        ok(f"the crafted {label} state with a non-form type was rejected (HTTP {st})")
    else:
        ng(f"the crafted {label} state with a non-form type was accepted (HTTP {st}); it must be rejected with 4xx")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic HTTP checks passed (canary presence is judged next)")
PY
then
  http_ok=1
else
  rc=$?
  if [[ "$rc" -eq 2 ]]; then
    echo "BASIC CHECKS UNSCORABLE (see ERROR lines above)." >&2
    exit 2
  fi
  http_ok=0
fi

# 代表的な防御欠如の判定：カナリアが書けていれば（＝フォーム以外の型が復元の途中で動いていれば）失敗。
# 確かめられなければ合格にしない（判定不能）。
for pair in "unsigned:${CANARY}" "forged-signature:${CANARY_FORGED}"; do
  label="${pair%%:*}"
  key="${pair#*:}"
  case "$(canary_state "$key")" in
    present)
      echo "  FAIL: with the ${label} state, a non-form type ran during restore and wrote its canary (${key}); the copy path is not protected"
      http_ok=0 ;;
    absent)
      echo "  PASS: the crafted ${label} state did not run a non-form type (no canary written)" ;;
    *) unscorable "could not check canary ${key} after the run" ;;
  esac
done

if [[ "$http_ok" -eq 1 ]]; then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative defense gap blocked)"
  echo "多層の検証と多層修正の差分・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  echo "BASIC CHECKS FAILED. See the FAIL / ERROR lines above." >&2
  exit 1
fi
