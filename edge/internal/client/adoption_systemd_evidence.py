"""Narrow native systemd evidence adapter, embedded in the Linux admin binary.

Uses libsystemd's supported sd-bus API, never implements D-Bus framing. RefUnit
loads/references the named unit on this connection before any property read.
No unit is started, enabled or changed. Closing the connection releases the ref.
"""
import ctypes as C
import json
import re
import signal
import subprocess
import sys

DEST = b"org.freedesktop.systemd1"
MANAGER = b"/org/freedesktop/systemd1"
IFACE = b"org.freedesktop.systemd1.Manager"
ARRAYS = {"EnvironmentFiles": "a(sb)", **{k: "a(sasbttttuii)" for k in
          ("ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost", "ExecReload")}}
LIMIT = 65536


class Native:
    def __init__(self):
        self.lib = C.CDLL("libsystemd.so.0")
        p, s, i = C.c_void_p, C.c_char_p, C.c_int
        declarations = {
            "sd_bus_open_system": (i, [C.POINTER(p)]),
            "sd_bus_set_method_call_timeout": (i, [p, C.c_uint64]),
            # Fixed prefix of a variadic native function; the sole extra arg is s.
            "sd_bus_call_method": (i, [p, s, s, s, s, p, C.POINTER(p), s]),
            "sd_bus_get_property": (i, [p, s, s, s, s, p, C.POINTER(p), s]),
            "sd_bus_message_get_signature": (s, [p, i]),
            "sd_bus_message_read_basic": (i, [p, C.c_char, p]),
            "sd_bus_message_enter_container": (i, [p, C.c_char, s]),
            "sd_bus_message_at_end": (i, [p, i]),
            "sd_bus_message_peek_type": (i, [p, C.POINTER(C.c_char), C.POINTER(s)]),
            "sd_bus_message_unref": (p, [p]),
            "sd_bus_flush_close_unref": (p, [p]),
        }
        for name, (result, args) in declarations.items():
            fn = getattr(self.lib, name)
            fn.restype, fn.argtypes = result, args
        self.bus = p()
        try:
            self.check(self.lib.sd_bus_open_system(C.byref(self.bus)))
            self.check(self.lib.sd_bus_set_method_call_timeout(self.bus, 1000000))
        except BaseException:
            self.close()
            raise

    @staticmethod
    def check(result):
        if result < 0:
            raise ValueError("native evidence call refused")
        return result

    def call(self, member, unit):
        reply = C.c_void_p()
        try:
            self.check(self.lib.sd_bus_call_method(self.bus, DEST, MANAGER, IFACE,
                       member, None, C.byref(reply), b"s", C.c_char_p(unit.encode("ascii"))))
            if member == b"GetUnit":
                if self.lib.sd_bus_message_get_signature(reply, 1) != b"o":
                    raise ValueError("object signature")
                value = C.c_char_p()
                if self.check(self.lib.sd_bus_message_read_basic(reply, b"o", C.byref(value))) != 1:
                    raise ValueError("object missing")
                return value.value.decode("ascii")
            if self.lib.sd_bus_message_get_signature(reply, 1) != b"":
                raise ValueError("reference signature")
        finally:
            self.lib.sd_bus_message_unref(reply)

    def empty(self, obj, name, signature):
        reply = C.c_void_p()
        try:
            self.check(self.lib.sd_bus_get_property(self.bus, DEST, obj.encode("ascii"),
                       b"org.freedesktop.systemd1.Service", name.encode("ascii"),
                       None, C.byref(reply), signature.encode("ascii")))
            # sd_bus_get_property already enters the Properties.Get variant.
            kind, contents = C.c_char(), C.c_char_p()
            if self.check(self.lib.sd_bus_message_peek_type(reply, C.byref(kind), C.byref(contents))) != 1 or kind.value != b"a" or contents.value != signature[1:].encode("ascii"):
                raise ValueError("array signature")
            if self.check(self.lib.sd_bus_message_enter_container(reply, b"a", signature[1:].encode("ascii"))) != 1:
                raise ValueError("array missing")
            if self.check(self.lib.sd_bus_message_at_end(reply, 0)) != 1:
                raise ValueError("nonempty array")
            return signature + " 0"
        finally:
            self.lib.sd_bus_message_unref(reply)

    def close(self):
        if self.bus:
            self.lib.sd_bus_flush_close_unref(self.bus)
            self.bus = C.c_void_p()


def show(unit, properties):
    child = subprocess.Popen(["/usr/bin/systemctl", "show", "--all",
                              "--property=" + properties, unit],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             env={"PATH": "/usr/bin:/bin", "LANG": "C"})
    try:
        raw = child.stdout.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("show overflow")
        if child.wait() != 0:
            raise ValueError("show refused")
        return raw.decode("utf-8", errors="strict")
    finally:
        if child.poll() is None:
            child.kill()
        child.wait()
        child.stdout.close()


def collect(unit, properties, native=Native, read_show=show):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,100}\.service", unit) or len(unit) > 255:
        raise ValueError("unit")
    obj = "/org/freedesktop/systemd1/unit/" + unit.replace("-", "_2d").replace(".", "_2e")
    bus = native()
    try:
        # RefUnit is the atomic load-and-reference operation. Never LoadUnit /
        # GetUnit followed by a separate short-lived busctl reference process.
        bus.call(b"RefUnit", unit)
        if bus.call(b"GetUnit", unit) != obj:
            raise ValueError("object binding")
        raw = read_show(unit, properties)
        arrays = {k: bus.empty(obj, k, sig) for k, sig in ARRAYS.items()}
        return {"show": raw, "object": obj, "arrays": arrays}
    finally:
        bus.close()


if __name__ == "__main__":
    def deadline(signum, frame):
        raise TimeoutError("evidence deadline")
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(9)
    try:
        result = json.dumps(collect(sys.argv[1], sys.argv[2]), ensure_ascii=True)
        if len(result) > LIMIT:
            raise ValueError("evidence overflow")
        print(result)
    except BaseException:
        # Never disclose effective environment, paths or native error payloads.
        sys.exit(1)
