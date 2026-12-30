# -*- coding: utf-8 -*-
"""cred.py — 凭据哈希与明文缓存（D-v4-2 拆分；D-v4-3 default/config 同步红线删除）。
全局单例 _MGR_CRED_PLAIN 唯一归属本模块；跨模块写入（CLI add-manager、
/manager/add）一律经 cache_manager_credential() 访问函数。"""
import hashlib
import secrets


def hash_credential(cred, iterations=120000):
    """纳管方凭据哈希（D-v4-1 D1 拍板：标准库 pbkdf2_hmac-SHA256，≥100k 迭代
    + 16 字节随机盐；存 `pbkdf2$<iter>$<salt_hex>$<hash_hex>` 格式串）。
    bcrypt 需 pip 依赖触碰 D-v3-2 零依赖红线，PBKDF2 为 NIST 等价方案。"""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("SHA-256", cred.encode("utf-8"), salt, iterations)
    return f"pbkdf2${iterations}${salt.hex()}${dk.hex()}"


def verify_credential(cred, stored):
    """凭据哈希比对（恒时比较）；格式不符返回 False。"""
    try:
        scheme, iter_s, salt_hex, hash_hex = str(stored).split("$")
        if scheme != "pbkdf2":
            return False
        dk = hashlib.pbkdf2_hmac("SHA-256", (cred or "").encode("utf-8"),
                                 bytes.fromhex(salt_hex), int(iter_s))
        return secrets.compare_digest(dk.hex(), hash_hex)
    except (ValueError, TypeError):
        return False


def new_manager_credential():
    """随机纳管方凭据（/manager/add 与 CLI add-manager 共用；打印一次不落盘明文）。
    token_hex(16)=128bit 熵（等价 43 字符 base64url 长密钥——D-v4-3 R4 降级形态）。"""
    return "mgr_" + secrets.token_hex(16)


# 纳管方凭据明文运行期缓存 {name: cred}（add-manager /manager/add 时填入；
# agent 重启后丢失属已知边界：机器主人重新持有凭据的场景经壳侧派活不受
# 影响——audit 依据此缓存缺失仅打印 [WARN]。D-v4-3：default/config 同步
# 红线已删，全部纳管方凭据统一走本缓存。）
_MGR_CRED_PLAIN = {}


def cache_manager_credential(name, cred):
    """_MGR_CRED_PLAIN 写入访问函数（唯一写入口；全局单例唯一归属，
    其他模块禁直接赋值）。"""
    _MGR_CRED_PLAIN[name] = cred


def get_manager_credential(row):
    """心跳凭据：哈希不可逆，明文凭据从运行期缓存取（创建时经
    cache_manager_credential 写入；None=无明文，跳过心跳）。
    D-v4-3：default 特例已删——全部纳管方统一从 _MGR_CRED_PLAIN 取。"""
    return _MGR_CRED_PLAIN.get(row["name"])
