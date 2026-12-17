#!/usr/bin/env python3
"""
Kiffy v2 terminal client — asyncio, standard library only.

Talks the framed JSON protocol (see kiffy_server.py docstring). Pass the same
--psk passphrase the server was started with to enable encrypted transport
(requires the `cryptography` package on both ends).
"""

import argparse
import asyncio
import base64
import getpass
import hashlib
import hmac
import json
import os
import sys
import threading
import time

MAX_FRAME = 64 * 1024

if __name__ == "__main__":
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if os.name == "nt" and sys.stdout.isatty():
        os.system("")  # Enable virtual terminal processing on Windows consoles.


def c(code):
    return code if sys.stdout.isatty() and "NO_COLOR" not in os.environ else ""


DIM, RESET, BOLD = c("\x1b[2m"), c("\x1b[0m"), c("\x1b[1m")
GREEN, YELLOW, RED = c("\x1b[32m"), c("\x1b[33m"), c("\x1b[31m")


def ts(sec):
    return time.strftime("%H:%M", time.localtime(sec or time.time()))


class KiffyClient:
    def __init__(self, host, port, psk=None):
        self.host, self.port, self.psk = host, port, psk
        self.reader = self.writer = None
        self.name = None
        self.admin = False
        self.enc = False
        self.cipher = None

    # -- wire -------------------------------------------------------------------

    async def send(self, obj, *, prefix_sent=False):
        payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
        if self.enc and self.cipher:
            payload = self.cipher.encrypt(payload)
        header = len(payload).to_bytes(4, "big")
        self.writer.write(header[1 if prefix_sent else 0:] + payload)
        await self.writer.drain()

    async def recv(self):
        try:
            header = await self.reader.readexactly(4)
            size = int.from_bytes(header, "big")
            if size == 0 or size > MAX_FRAME:
                return None
            payload = await self.reader.readexactly(size)
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            return None
        if self.enc and self.cipher:
            try:
                payload = self.cipher.decrypt(payload)
            except Exception:
                return None
        try:
            obj = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return obj if isinstance(obj, dict) else None

    # -- session --------------------------------------------------------------------

    async def connect(self):
        try:
            self.reader, self.writer = await asyncio.wait_for(asyncio.open_connection(self.host, self.port), 10)
        except OSError as e:
            print(f"{RED}✗ Нет связи с {self.host}:{self.port} — {e}{RESET}")
            return False

        # Both Kiffy servers identify TCP by the first byte of hello's length.
        self.writer.write(b"\x00")
        await self.writer.drain()
        first = await asyncio.wait_for(self.recv(), 10)
        proof = None
        if not first:
            print(f"{RED}✗ Сервер закрыл соединение.{RESET}")
            return False
        if first.get("t") == "nonce":
            if not self.psk and sys.stdin.isatty():
                self.psk = getpass.getpass("Пароль сервера (PSK): ")
            if not self.psk:
                print("Укажите пароль сервера через --psk или KIFFY_PSK.")
                return False
            self._derive_cipher(first["nonce"])
            proof = hmac.new(self.psk.encode(), first["nonce"].encode(), hashlib.sha256).hexdigest()
        elif first.get("t") != "hi":
            print(first.get("msg", "Неизвестный ответ сервера"))
            return False
        elif self.psk:
            print("Сервер без PSK. Для входа уберите пароль.")
            return False

        await self.send({"t": "hello", "v": 2, "user": self.name, "proof": proof}, prefix_sent=True)
        self.enc = self.cipher is not None

        resp = await asyncio.wait_for(self.recv(), 10)
        if resp and resp.get("t") == "pw":
            pw = getpass.getpass("Пароль администратора: ")
            await self.send({"t": "auth", "pw": pw})
            resp = await asyncio.wait_for(self.recv(), 10)
        if not resp:
            print(f"{RED}✗ Нет ответа. Проверьте подключение и пароль.{RESET}")
            return False
        if resp.get("t") == "error":
            print(f"{RED}✗ {resp.get('msg')}{RESET}")
            return False
        if resp.get("t") != "welcome":
            print(f"{RED}✗ Неизвестный ответ сервера.{RESET}")
            return False

        self.admin = bool(resp.get("admin"))
        users = ", ".join(u["n"] for u in resp.get("users", []))
        print(f"{GREEN}✓ Вход выполнен · {BOLD}{self.name}{RESET}{GREEN}"
              f"{'  🌟 admin' if self.admin else ''} | в сети: {users}{RESET}")
        for m in resp.get("history", []):
            self.render(m, replay=True)
        return True

    def _derive_cipher(self, nonce):
        from cryptography.fernet import Fernet
        raw = hashlib.sha256((self.psk + "|" + nonce).encode()).digest()
        self.cipher = Fernet(base64.urlsafe_b64encode(raw))

    # -- rendering ----------------------------------------------------------------------

    def render(self, m, replay=False):
        t = m.get("t")
        tag = "" if replay else f"{DIM}{ts(m.get('ts'))}{RESET} "
        if t == "msg":
            star = "⭐" if m.get("star") else ""
            print(f"\r{tag}{star}{BOLD}{m['from']}{RESET}: {m['text']}")
        elif t == "pm":
            print(f"\r{tag}{YELLOW}🔒 [личное] {BOLD}{m['from']}{RESET}{YELLOW}: {m['text']}{RESET}")
        elif t == "pm_sent":
            print(f"\r{DIM}→ {m['to']}{RESET}")
        elif t == "global":
            print(f"\r{tag}{YELLOW}📢 [GLOBAL] {m['from']}: {m['text']}{RESET}")
        elif t == "pong":
            print(f"Задержка: {round((time.monotonic() - m['ts']) * 1000)} мс")
        elif t == "sys":
            print(f"\r{tag}{DIM}{m['text']}{RESET}")
        elif t == "error":
            print(f"\r{RED}✗ {m.get('msg')}{RESET}")

    async def receiver(self):
        while True:
            m = await self.recv()
            if m is None:
                print(f"\r{DIM}— соединение закрыто —{RESET}")
                return
            self.render(m)

    async def input_loop(self):
        # A blocking console read must not hold asyncio.run open after disconnect.
        loop = asyncio.get_running_loop()
        lines = asyncio.Queue()

        def read_console():
            for line in sys.stdin:
                if loop.is_closed():
                    return
                loop.call_soon_threadsafe(lines.put_nowait, line.strip())
            if not loop.is_closed():
                loop.call_soon_threadsafe(lines.put_nowait, "/exit")

        threading.Thread(target=read_console, daemon=True).start()
        while True:
            if sys.stdin.isatty():
                print(f"{BOLD}{self.name} ›{RESET} ", end="", flush=True)
            line = await lines.get()
            if not line:
                continue
            if line.lower() == "/exit":
                await self.send({"t": "exit"})
                return
            if line == "/clear":
                print(c("\033[2J\033[H"), end="")
                continue
            if line == "/ping":
                await self.send({"t": "ping", "ts": time.monotonic()})
                continue
            if len(line.encode()) > 16384:
                print("Слишком длинное сообщение (максимум 16 КБ)")
                continue
            await self.send({"t": "msg", "text": line})

    async def run(self):
        try:
            if not await self.connect():
                return 1
            print(f"{DIM}/users   /s имя текст   /ping   /clear   /help   /exit{RESET}")
            tasks = [asyncio.create_task(fn()) for fn in (self.receiver, self.input_loop)]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            for task in done:
                task.result()
            return 0
        except asyncio.TimeoutError:
            print("Сервер не ответил за 10 секунд.")
        except (ConnectionError, OSError, EOFError) as exc:
            print(f"Соединение прервано: {exc}")
        except ImportError:
            print("Для PSK установите cryptography: python -m pip install cryptography")
        finally:
            if self.writer:
                self.writer.close()
        return 1


async def amain():
    ap = argparse.ArgumentParser(description="Терминальный клиент Kiffy")
    ap.add_argument("host", nargs="?", help="адрес сервера, можно с портом")
    ap.add_argument("-p", "--port", type=int, default=8888)
    ap.add_argument("-u", "--user", help="имя пользователя")
    ap.add_argument("--psk", help="пароль сервера (также KIFFY_PSK)")
    args = ap.parse_args()

    print(f"{GREEN}{BOLD}Kiffy{RESET}  /  Терминал")
    host = args.host or input("Сервер [127.0.0.1]: ").strip() or "127.0.0.1"
    name = args.user or input("Имя: ").strip()
    psk = args.psk or os.getenv("KIFFY_PSK")
    if host.count(":") == 1:
        host, port = host.split(":")
        if not port.isdecimal():
            ap.error("Некорректный порт")
        args.port = int(port)
    if not 1 <= args.port <= 65535:
        ap.error("Порт должен быть от 1 до 65535")

    client = KiffyClient(host, args.port, psk)
    client.name = name
    return await client.run()


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(amain()))
    except (KeyboardInterrupt, EOFError):
        print()
