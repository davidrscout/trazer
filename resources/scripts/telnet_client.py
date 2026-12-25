#!/usr/bin/env python3
"""
TELNET CLIENT CON NEGOCIACIÓN IAC — asset de trazer
Nacido del engagement HTB Meow (evidencia runlog): los telnetd mudos exigen
negociación IAC completa + banner retardado (~10s) + cooldown entre conexiones (~20s).

USO:
  Probar si el servicio responde (dump hex, R5/R10):
      python telnet_client.py <host-en-scope> --probe --db engagement.db --eng eng_01

  Login interactivo automatizado (default creds):
      python telnet_client.py <host-en-scope> -u root --db engagement.db --eng eng_01
      python telnet_client.py <host-en-scope> -u admin -p admin --db engagement.db --eng eng_01

  Ejecutar comandos tras login (FASE PIVOT / post-ex):
      python telnet_client.py <host-en-scope> -u root -c "id" --db engagement.db --eng eng_01

NOTAS ANTI-FALSO-NEGATIVO (no modificar estos comportamientos sin evidencia):
  - banner_wait=12: muchos telnetd retardan el prompt varios segundos.
  - respeta el cooldown: SI vas a reconectar, espera >=20s o el servicio devolverá 0 bytes.
  - Un login puede NO pedir password (root::blank, ver /etc/shadow). El script lo detecta.
Solo stdlib de Python. Compatible Windows/Linux/macOS (UTF-8 forzado por cp1252 en Win).
"""
import argparse, socket, sys, threading, time, uuid, os
from scope_guard import require_active_scope

os.environ.setdefault("PYTHONIOENCODING", "utf-8")

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT_TTYPE = 24  # respondemos WILL solo a terminal-type; resto WONT/DONT


class TelnetClient:
    def __init__(self, host, port=23, verbose=False):
        self.host, self.port, self.verbose = host, port, verbose
        self.sock = None

    def log(self, *a):
        if self.verbose:
            print("[*]", *a, file=sys.stderr)

    def connect(self, timeout=12):
        self.sock = socket.create_connection((self.host, self.port), timeout=timeout)
        self.log("connected")

    def _negotiate(self, data):
        """Procesa secuencias IAC: responde WONT/DO a todo salvo TTYPE (WILL).
        Devuelve el payload visible (sin IAC)."""
        payload = b""
        replies = bytearray()
        i = 0
        n = len(data)
        while i < n:
            b = data[i]
            if b != IAC:
                payload += data[i:i+1]
                i += 1
                continue
            if i + 1 >= n:
                break
            cmd = data[i+1]
            if cmd in (DO, DONT, WILL, WONT):
                if i + 2 >= n:
                    break
                opt = data[i+2]
                if cmd == DO:
                    resp = WILL if opt == OPT_TTYPE else WONT
                    replies += bytes((IAC, resp, opt))
                    self.log(f"DO {opt} -> {'WILL' if opt==OPT_TTYPE else 'WONT'}")
                elif cmd == WILL:
                    replies += bytes((IAC, DONT, opt))
                i += 3
            elif cmd == SB:  # subnegociación (p.ej. pedir TTYPE) hasta IAC SE
                j = data.find(bytes((IAC, SE)), i)
                if j == -1:
                    break
                seg = data[i:j]
                if len(seg) > 2 and seg[2] == OPT_TTYPE:
                    replies += bytes((IAC, SB, OPT_TTYPE, 0)) + b"xterm" + bytes((IAC, SE))
                i = j + 2
            elif cmd in (IAC,):  # IAC IAC = literal 255
                payload += b"\xff"
                i += 2
            elif cmd == SB or cmd == SE:
                i += 2
            else:  # NOP, GA, etc.
                i += 2
        if replies:
            self.sock.sendall(bytes(replies))
        return payload

    def read_until_tokens(self, tokens, total_wait=None, chunk_wait=2.0):
        """Lee hasta ver alguno de `tokens` o agotar total_wait. Maneja IAC."""
        end = time.time() + (total_wait if total_wait else 1e9)
        buf_plain = b""
        while time.time() < end:
            try:
                self.sock.settimeout(chunk_wait)
                data = self.sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            buf_plain += self._negotiate(data)
            text = buf_plain.decode("utf-8", "replace")
            low = text.lower()
            for t in tokens:
                if t.lower() in low:
                    return text, t
        return buf_plain.decode("utf-8", "replace"), None

    def probe(self, banner_wait=14):
        """(R10) ¿Servicio vivo? Dump hex del primer responso. Antes de declarar nada."""
        self.connect()
        print(f"[*] conectado a {self.host}:{self.port} | dump hex ({banner_wait}s de paciencia, "
              "un telnetd tarda SU prompt en llegar...)")
        start = time.time()
        try:
            while time.time() - start < banner_wait:
                self.sock.settimeout(2.0)
                data = self.sock.recv(4096)
                if not data:
                    continue
                self._negotiate(data)  # mantiene contestación IAC viva
                printable = "".join(chr(c) if 32 <= c < 127 else "." for c in data)
                print(f"[{time.time()-start:5.1f}s] {len(data):4d}B {printable}")
                print(f"         hex={data.hex()[:96]}{'...' if len(data)>48 else ''}")
        except socket.timeout:
            pass
        finally:
            self.close()

    def session(self, user, password, commands, banner_wait=12, settle=6):
        """Login completo + comandos. Devuelve transcript íntegro."""
        self.connect()
        self.log(f"esperando login prompt (hasta {banner_wait}s: IAC + retardo normal)")
        text, tok = self.read_until_tokens(["login:", "username:"], total_wait=banner_wait)
        if not tok:
            raise RuntimeError(f"No apareció prompt de login en {banner_wait}s (lee output manual: {text!r})")
        self.sock.sendall(user.encode() + b"\n")
        time.sleep(settle // 2)
        # Puede pedir password... o NO pedirla (blank). Detectamos ambos:
        text, tok = self.read_until_tokens(["password:", "#", "$", ">"], total_wait=settle)
        if tok == "password:":
            self.sock.sendall((password or "").encode() + b"\n")
            time.sleep(1.5)
            text, _ = self.read_until_tokens(["#", "$", ">", "incorrect"], total_wait=settle,
                                             )
            if "incorrect" in text.lower():
                raise RuntimeError(f"Credencial rechazada: {text[-200:]!r}")
        transcript = text
        for c in commands or []:
            nonce = uuid.uuid4().hex[:8]
            part_a = f"__ENDCMD_{nonce}_"
            part_b = "OK__"
            marker = part_a + part_b
            # Token partido en printf: el eco PTY muestra "'part_a' 'part_b'", jamás el marker unido.
            wire_cmd = f"{c}; printf '%s%s\\n' '{part_a}' '{part_b}'\r\n"
            self.sock.sendall(wire_cmd.encode("utf-8"))
            text, matched = self.read_until_tokens([marker], total_wait=30)
            if not matched:
                more, _ = self.read_until_tokens([marker], total_wait=30)
                text += "\n" + more
            clean_lines = [
                ln for ln in text.replace(marker, "").splitlines()
                if part_a not in ln
            ]
            transcript += "\n--- CMD: %s ---\n%s" % (c, "\n".join(clean_lines).strip())
        return transcript

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def self_test():
    """Prueba determinista en loopback (127.0.0.1): negociación IAC + eco PTY + marcador partido."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    err_holder = []

    def _mock_telnetd():
        try:
            conn, _ = srv.accept()
            conn.settimeout(5.0)
            # Enviar negociación IAC DO TTYPE (24) y WILL ECHO (1)
            conn.sendall(bytes((IAC, DO, OPT_TTYPE, IAC, WILL, 1)))
            iac_reply = conn.recv(64)
            if bytes((IAC, WILL, OPT_TTYPE)) not in iac_reply:
                err_holder.append(f"respuesta IAC inesperada: {iac_reply!r}")
            conn.sendall(b"Ubuntu 22.04 LTS\r\nlogin: ")
            user_line = b""
            while b"\n" not in user_line:
                user_line += conn.recv(256)
            conn.sendall(user_line + b"Password: ")
            pw_line = b""
            while b"\n" not in pw_line:
                pw_line += conn.recv(256)
            conn.sendall(b"Welcome\r\n$ ")
            cmd_line = b""
            while b"\n" not in cmd_line:
                cmd_line += conn.recv(512)
            # Simular eco PTY literal de la línea enviada ANTES de la salida real (trampa KB-WIN-02)
            conn.sendall(cmd_line)
            time.sleep(0.05)
            decoded = cmd_line.decode("utf-8", "replace")
            # Extraer las dos mitades del printf '%s%s\n' 'A' 'B'
            parts = decoded.split("'")
            emitted_marker = (parts[3] + parts[5]) if len(parts) >= 6 else "MISSING"
            conn.sendall(f"uid=1000(labtest)\r\n{emitted_marker}\r\n$ ".encode("utf-8"))
            conn.close()
        except Exception as exc:
            err_holder.append(str(exc))
        finally:
            srv.close()

    t = threading.Thread(target=_mock_telnetd, daemon=True)
    t.start()
    cli = TelnetClient("127.0.0.1", port=port)
    try:
        out = cli.session("labuser", "labpass", ["id"], banner_wait=4, settle=2)
    finally:
        cli.close()
    t.join(timeout=3)
    if err_holder:
        raise RuntimeError("fallo servidor mock IAC: " + "; ".join(err_holder))
    if "uid=1000(labtest)" not in out:
        raise RuntimeError(f"el eco PTY cortó la salida antes del resultado real: {out!r}")
    import contextlib
    import io
    import tempfile
    import engagement_runner
    with tempfile.TemporaryDirectory(prefix="telnet_scope_test_") as td:
        db = os.path.join(td, "engagement.db")
        engagement_runner.start_engagement(
            db, "eng_telnet_test", "telnet self-test", ["127.0.0.1"], mode="LAB"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            blocked_rc = main(["192.0.2.1", "--probe", "--db", db, "--eng", "eng_telnet_test"])
        if blocked_rc != 2:
            raise RuntimeError("R33 CLI de Telnet no bloqueó el destino fuera de alcance")
    print("TELNET-IAC OK (WILL TTYPE / DONT resto)")
    print("R33-SCOPE OK (destino fuera de alcance bloqueado antes de conectar)")
    print("TELNET-SPLIT-MARKER OK (inmune a eco PTY retardado)")
    print("SELF-TEST PASS (loopback IAC + login + split-token command output)")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Cliente telnet con negociación IAC (stdlib)")
    ap.add_argument("host", nargs="?", help="Host o IP destino")
    ap.add_argument("port_pos", nargs="?", type=int, default=None, help="Puerto opcional posicional")
    ap.add_argument("-P", "--port", type=int, default=23)
    ap.add_argument("--probe", action="store_true", help="solo test de vida + dump hex (R10)")
    ap.add_argument("--login", action="store_true", help="alias compatible KB-WIN-02 para iniciar sesión")
    ap.add_argument("--exec", dest="exec_mode", action="store_true", help="alias compatible KB-WIN-02 para ejecutar comando")
    ap.add_argument("-u", "--user")
    ap.add_argument("-p", "--password", default="")
    ap.add_argument("-c", "--commands", "--cmd", dest="commands", nargs="*", default=[], help="comandos a ejecutar tras login")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--db", default="engagement.db", help="DB del engagement con scope registrado")
    ap.add_argument("--eng", default="eng_default", help="ID del engagement activo")
    ap.add_argument("--self-test", action="store_true", help="ejecuta self-test local en 127.0.0.1")
    args = ap.parse_args(argv)

    if args.self_test:
        self_test()
        return
    if not args.host:
        ap.error("indica <host> o usa --self-test")

    try:
        # Do not resolve DNS or create a socket until scope and engagement are verified.
        require_active_scope(args.db, args.eng, args.host)
    except Exception as exc:
        print(f"FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    eff_port = args.port_pos if args.port_pos is not None else args.port
    cli = TelnetClient(args.host, eff_port, args.verbose)
    try:
        if args.probe:
            cli.probe()
            return
        if not args.user:
            ap.error("usa --probe o -u/--user <usuario>")
        out = cli.session(args.user, args.password, args.commands)
        print(out)
    except Exception as exc:
        print(f"FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        cli.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
