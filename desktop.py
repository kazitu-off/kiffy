"""Windows shell for Kiffy. The optional LAN server lives only while the window is open."""
import asyncio
import os
import sys
import threading
from pathlib import Path

from kiffy_server import KiffyServer


class Host:
    def __init__(self):
        self._thread = None
        self._lock = threading.Lock()

    async def _serve(self, server, ready):
        self._loop = asyncio.get_running_loop()
        self._stop = asyncio.Event()
        listener = await asyncio.start_server(server.handle_conn, server.host, server.port, limit=1 << 20)
        try:
            asyncio.create_task(server.sweep())
            ready.set()
            await self._stop.wait()
        finally:
            # asyncio.run cancels remaining sessions once this coroutine exits.
            # Waiting for the listener first would hang on connected clients.
            listener.close()

    def start(self, port, password):
        with self._lock:
            if self._thread and self._thread.is_alive():
                return {"error": "Сервер уже запущен"}
            if not isinstance(port, int) or not 1024 <= port <= 65535 or not password:
                return {"error": "Укажите порт от 1024 до 65535 и пароль администратора"}
            server = KiffyServer(port=port, admin_password=password)
            ready = threading.Event()
            result = {"ip": server.local_ips()[0], "port": port}

            def run():
                try:
                    asyncio.run(self._serve(server, ready))
                except OSError as exc:
                    result["error"] = f"Не удалось открыть порт {port}. {exc}"
                finally:
                    ready.set()

            self._thread = threading.Thread(target=run, daemon=True)
            self._thread.start()
            ready.wait()
            return result

    def stop(self):
        with self._lock:
            if self._thread and self._thread.is_alive():
                self._loop.call_soon_threadsafe(self._stop.set)
                self._thread.join()
            self._thread = None


def main():
    import webview

    self_test = "--self-test" in sys.argv
    host = Host()
    page = Path(__file__).resolve().with_name("app.html").as_uri()
    window = webview.create_window("Kiffy", page + "#desktop", js_api=host, hidden=self_test,
                                   width=1160, height=760, min_size=(760, 540),
                                   background_color="#f5f5f7")
    window.events.closed += host.stop
    if self_test:
        # Exercise the actual packaged WebView2 without opening a network port.
        passed = threading.Event()

        def verify():
            try:
                if window.evaluate_js("""
                    document.getElementById('dlgScrim').classList.contains('show') &&
                    document.getElementById('login').onsubmit instanceof Function &&
                    typeof window.pywebview.api.start === 'function' &&
                    typeof window.pywebview.api.stop === 'function'
                """):
                    passed.set()
            finally:
                window.destroy()

        window.events.loaded += verify
        webview.start(gui="edgechromium")
        return 0 if passed.is_set() else 1

    profile = Path(os.environ["LOCALAPPDATA"]) / "Kiffy" / "WebView"
    webview.start(gui="edgechromium", private_mode=False, storage_path=str(profile))


if __name__ == "__main__":
    sys.exit(main())
