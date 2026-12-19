"""legacy_state 1.4.2（架空の部品・教材用の創作）

このラボで「保守が終わったフレームワークの部品」の役を担う、フォームの状態を文字列に直列化して
クライアントに持たせ、次の要求で元のオブジェクトに復元する部品です。実在する製品・ライブラリの
再現ではありません。教材の設定では、提供側の保守（脆弱性への対応）は何年も前に終わっています。

直列化の形式（架空の LSF1 形式）：
  "LSF1." + base64url(JSON)
  JSON の中の {"@type": "<型名>", "fields": {...}} を、登録済みの型の restore() で元に戻す。
  fields の値に同じ形の入れ子があれば、入れ子を先に元に戻してから親を戻す。
署名（任意の機能）：hex(HMAC-SHA256(鍵, 状態の文字列))。restore() の既定は verify=False で、
  署名のヘッダを受け取っても確かめない。

型の表（_REGISTRY）には、フォームの型（form.*）のほかに、部品に同梱された保守用の型（ops.*）も
登録されている。ops.* の restore() は、復元の途中でファイルを書いたり読んだりする。
どちらの操作も DATA_ROOT（既定 /app/data）の外には届かない（教材の安全のための制限）。
"""
import base64
import hashlib
import hmac
import json
import os
import pathlib

VERSION = "1.4.2"
FORMAT_PREFIX = "LSF1."
MAX_TOKEN_CHARS = 8192
MAX_DEPTH = 16
DATA_ROOT = pathlib.Path(os.environ.get("LEGACY_DATA_ROOT", "/app/data"))


class StateError(ValueError):
    """状態の文字列を元に戻せないとき。"""


_REGISTRY: dict = {}


def register(type_name):
    def deco(cls):
        _REGISTRY[type_name] = cls
        cls.type_name = type_name
        return cls
    return deco


def registered_types():
    return sorted(_REGISTRY)


def encode(tree) -> str:
    raw = json.dumps(tree, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return FORMAT_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode(token):
    if not isinstance(token, str) or not token.startswith(FORMAT_PREFIX) or len(token) > MAX_TOKEN_CHARS:
        raise StateError("malformed_state")
    body = token[len(FORMAT_PREFIX):]
    try:
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise StateError("malformed_state") from exc


def sign(token: str, key: str) -> str:
    return hmac.new(key.encode("utf-8"), token.encode("utf-8"), hashlib.sha256).hexdigest()


def signature_ok(token, signature, key) -> bool:
    if not isinstance(token, str) or not isinstance(signature, str) or not key:
        return False
    return hmac.compare_digest(sign(token, key), signature.strip().lower())


def build(node, depth=0):
    """入れ子を先に元に戻し、型名で登録済みの restore() を引いて呼ぶ。"""
    if depth > MAX_DEPTH:
        raise StateError("state_too_deep")
    if isinstance(node, list):
        return [build(x, depth + 1) for x in node]
    if isinstance(node, dict):
        if "@type" in node:
            cls = _REGISTRY.get(node.get("@type"))
            if cls is None:
                raise StateError("unknown_type")
            fields = node.get("fields") or {}
            if not isinstance(fields, dict):
                raise StateError("malformed_state")
            restored = {str(k): build(v, depth + 1) for k, v in fields.items()}
            return cls.restore(restored)
        return {str(k): build(v, depth + 1) for k, v in node.items()}
    return node


def restore(token, signature=None, key=None, verify=False):
    """状態の文字列を元のオブジェクトに戻す。verify=True のときだけ署名を確かめる（既定は確かめない）。"""
    if verify and not signature_ok(token, signature, key):
        raise StateError("bad_signature")
    return build(decode(token))


def issue(tree, key):
    token = encode(tree)
    return token, sign(token, key)


# ---------------- フォームの型 ----------------

@register("form.Paging")
class Paging:
    def __init__(self, page: int, size: int):
        self.page, self.size = page, size

    @classmethod
    def restore(cls, f):
        try:
            page, size = int(f.get("page", 1)), int(f.get("size", 3))
        except (TypeError, ValueError) as exc:
            raise StateError("bad_paging") from exc
        if not (1 <= page <= 1000 and 1 <= size <= 10):
            raise StateError("bad_paging")
        return cls(page, size)

    def to_tree(self):
        return {"@type": "form.Paging", "fields": {"page": self.page, "size": self.size}}


@register("form.SearchState")
class SearchState:
    def __init__(self, area, paging: Paging):
        self.area, self.paging = area, paging

    @classmethod
    def restore(cls, f):
        paging = f.get("paging")
        if not isinstance(paging, Paging):
            raise StateError("bad_search_state")
        return cls(f.get("area", ""), paging)

    def to_tree(self):
        return {"@type": "form.SearchState", "fields": {"area": str(self.area), "paging": self.paging.to_tree()}}


# ---------------- 部品に同梱された保守用の型 ----------------

def _inside_data_root(rel) -> pathlib.Path:
    root = DATA_ROOT.resolve()
    target = (root / str(rel)).resolve()
    if target == root or root not in target.parents:
        raise StateError("outside_data_root")
    return target


@register("ops.CacheWrite")
class CacheWrite:
    """キャッシュの事前生成：復元するときに value を DATA_ROOT/cache/<key>.txt に書く。"""

    def __init__(self, key: str):
        self.key = key

    @classmethod
    def restore(cls, f):
        name = pathlib.PurePosixPath(str(f.get("key", ""))).name
        if not name or name in (".", ".."):
            raise StateError("bad_cache_key")
        target = _inside_data_root(f"cache/{name}.txt")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(f.get("value", ""))[:4096], encoding="utf-8")
        return cls(name)

    def __str__(self):
        return f"cache:{self.key}"


@register("ops.Include")
class Include:
    """テンプレートの差し込み：復元するときに DATA_ROOT の下のファイルを読み、その文字列として振る舞う。"""

    def __init__(self, text: str):
        self.text = text

    @classmethod
    def restore(cls, f):
        target = _inside_data_root(f.get("path", ""))
        if not target.is_file():
            raise StateError("include_not_found")
        return cls(target.read_text(encoding="utf-8", errors="replace")[:65536])

    def __str__(self):
        return self.text
