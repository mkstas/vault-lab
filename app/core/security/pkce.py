import base64
import hashlib
import hmac


MIN_VERIFIER_LENGTH = 43
MAX_VERIFIER_LENGTH = 128


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compute_code_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return _b64url(digest)


def verify_pkce(code_verifier: str, code_challenge: str, method: str = "S256") -> bool:
    if not code_verifier or not code_challenge:
        return False

    if not (MIN_VERIFIER_LENGTH <= len(code_verifier) <= MAX_VERIFIER_LENGTH):
        return False

    if method == "S256":
        try:
            expected = compute_code_challenge(code_verifier)
        except UnicodeEncodeError:
            return False
        return hmac.compare_digest(expected, code_challenge)

    if method == "plain":
        return hmac.compare_digest(code_verifier, code_challenge)

    return False
