#!/usr/bin/env python3
"""Создание локального .env без перезаписи существующих секретов."""
import secrets
from pathlib import Path
p=Path(__file__).resolve().parent
target=p/".env"
if target.exists():raise SystemExit(".env уже существует, секреты сохранены.")
text=(p/".env.example").read_text(encoding="utf-8")
text=text.replace("POSTGRES_PASSWORD=\n","POSTGRES_PASSWORD="+secrets.token_hex(24)+"\n",1)
text=text.replace("CONTROLLER_TOKEN=\n","CONTROLLER_TOKEN="+secrets.token_hex(32)+"\n",1)
with target.open("x",encoding="utf-8") as f:f.write(text)
print("Локальный .env создан. Режим по умолчанию demo.")
