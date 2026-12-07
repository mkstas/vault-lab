"""Генерация RSA-ключей для подписи JWT.

Использование:
    python scripts/gen_keys.py
    python scripts/gen_keys.py --path ./keys/rsa_private.pem --size 4096
"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.core.security.jwt_rsa import generate_rsa_keypair


def main() -> None:
    parser = argparse.ArgumentParser(description="Сгенерировать RSA-пару для Vault")
    parser.add_argument("--path", default="./keys/rsa_private.pem")
    parser.add_argument("--size", type=int, default=2048)
    args = parser.parse_args()

    private_path, public_path = generate_rsa_keypair(args.path, key_size=args.size)
    print(f"Приватный ключ: {private_path}")
    print(f"Публичный ключ: {public_path}")
    print("Не коммитьте keys/ в репозиторий.")


if __name__ == "__main__":
    main()
