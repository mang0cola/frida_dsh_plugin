#!/usr/bin/env python3
"""Persistent, cancellable Frida Python worker for frida-dsh-plugin."""

import base64
import json
import os
import sys
import threading
from typing import Any, Dict

import frida


write_lock = threading.Lock()
state_lock = threading.Lock()
devices: Dict[str, Any] = {}
sessions: Dict[str, Any] = {}
scripts: Dict[str, Any] = {}
cancellables: Dict[int, Any] = {}
remote_addresses = set()
next_session_id = 1
next_script_id = 1


def json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"__frida_bytes__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, bytearray):
        return {"__frida_bytes__": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, dict):
        return {str(key): json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_value(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def emit(value: Any) -> None:
    line = json.dumps(json_value(value), ensure_ascii=False, separators=(",", ":"))
    with write_lock:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


def required(mapping: Dict[str, Any], key: str) -> Any:
    if key not in mapping:
        raise ValueError("missing parameter: " + key)
    return mapping[key]


def device_of(params: Dict[str, Any]) -> Any:
    handle = required(params, "device")
    if handle not in devices:
        raise ValueError("unknown device handle: " + str(handle))
    return devices[handle]


def session_of(params: Dict[str, Any]) -> Any:
    handle = required(params, "session")
    if handle not in sessions:
        raise ValueError("unknown session handle: " + str(handle))
    return sessions[handle]


def script_of(params: Dict[str, Any]) -> Any:
    handle = required(params, "script")
    if handle not in scripts:
        raise ValueError("unknown script handle: " + str(handle))
    return scripts[handle]


def resolve_device(params: Dict[str, Any]) -> Any:
    config = required(params, "config")
    alias = required(config, "alias")
    handle = "device:" + alias
    if handle in devices:
        device = devices[handle]
        return {"handle": handle, "id": device.id, "name": device.name, "type": device.type}

    kind = required(config, "kind")
    timeout = float(config.get("timeoutMs", 0)) / 1000.0
    if kind == "local":
        device = frida.get_local_device()
    elif kind == "usb":
        device_id = config.get("id")
        device = frida.get_usb_device(timeout) if device_id is None else frida.get_device(device_id, timeout)
    elif kind == "id":
        device = frida.get_device(required(config, "id"), timeout)
    elif kind == "remote":
        address = required(config, "address")
        token_env = config.get("tokenEnv")
        token = None if token_env is None else os.environ.get(token_env)
        if token_env is not None and token is None:
            raise ValueError("environment variable is not set: " + token_env)
        device = frida.get_device_manager().add_remote_device(
            address,
            certificate=config.get("certificate"),
            origin=config.get("origin"),
            token=token,
            keepalive_interval=config.get("keepaliveInterval"),
        )
        remote_addresses.add(address)
    else:
        raise ValueError("unknown device kind: " + str(kind))
    devices[handle] = device
    return {"handle": handle, "id": device.id, "name": device.name, "type": device.type}


def dispatch(operation: str, params: Dict[str, Any]) -> Any:
    global next_session_id, next_script_id

    if operation == "resolve_device":
        return resolve_device(params)
    if operation == "enumerate_processes":
        scope = params.get("scope", "minimal")
        return [{"pid": int(item.pid), "name": item.name} for item in device_of(params).enumerate_processes(scope=scope)]
    if operation == "enumerate_applications":
        scope = params.get("scope", "minimal")
        return [
            {"identifier": item.identifier, "name": item.name, "pid": int(item.pid)}
            for item in device_of(params).enumerate_applications(scope=scope)
        ]
    if operation == "attach":
        session = device_of(params).attach(required(params, "target"))
        with state_lock:
            handle = "session:" + str(next_session_id)
            next_session_id += 1
            sessions[handle] = session

        def on_detached(*args: Any) -> None:
            reason = str(args[0]) if args else "unknown"
            emit({"event": "session-detached", "handle": handle, "reason": reason})

        session.on("detached", on_detached)
        return {"handle": handle}
    if operation == "spawn":
        request = params.get("request") or {}
        program = required(params, "program")
        kwargs: Dict[str, Any] = {}
        if request.get("argv") is not None:
            kwargs["argv"] = [program] + request["argv"]
        if request.get("env") is not None:
            kwargs["env"] = request["env"]
        if request.get("cwd") is not None:
            kwargs["cwd"] = request["cwd"]
        return int(device_of(params).spawn(program, **kwargs))
    if operation == "resume":
        device_of(params).resume(int(required(params, "pid")))
        return None
    if operation == "kill":
        device_of(params).kill(int(required(params, "pid")))
        return None
    if operation == "create_script":
        kwargs = {}
        if params.get("name"):
            kwargs["name"] = params["name"]
        runtime = params.get("runtime")
        if runtime and runtime != "default":
            kwargs["runtime"] = runtime
        script = session_of(params).create_script(required(params, "source"), **kwargs)
        with state_lock:
            handle = "script:" + str(next_script_id)
            next_script_id += 1
            scripts[handle] = script

        def on_message(message: Any, data: Any) -> None:
            encoded = None if data is None else base64.b64encode(bytes(data)).decode("ascii")
            emit({"event": "script-message", "handle": handle, "message": message, "data": encoded})

        def on_log(level: str, text: str) -> None:
            emit({
                "event": "script-message",
                "handle": handle,
                "message": {"type": "log", "level": level, "payload": text},
                "data": None,
            })

        script.on("message", on_message)
        script.set_log_handler(on_log)
        return {"handle": handle}
    if operation == "load_script":
        script_of(params).load()
        return None
    if operation == "unload_script":
        handle = required(params, "script")
        script_of(params).unload()
        scripts.pop(handle, None)
        return None
    if operation == "call_rpc":
        script = script_of(params)
        return script._rpc_request("call", required(params, "exportName"), params.get("args") or [])
    if operation == "detach_session":
        handle = required(params, "session")
        session_of(params).detach()
        sessions.pop(handle, None)
        return None
    if operation == "dispose":
        dispose_all()
        return None
    raise ValueError("unknown operation: " + operation)


def dispose_all() -> None:
    for handle, script in list(scripts.items()):
        try:
            script.unload()
        except Exception:
            pass
        scripts.pop(handle, None)
    for handle, session in list(sessions.items()):
        try:
            session.detach()
        except Exception:
            pass
        sessions.pop(handle, None)
    manager = frida.get_device_manager()
    for address in list(remote_addresses):
        try:
            manager.remove_remote_device(address)
        except Exception:
            pass
        remote_addresses.discard(address)
    devices.clear()


def run_request(request: Dict[str, Any]) -> None:
    request_id = int(required(request, "id"))
    cancellable = frida.Cancellable()
    with state_lock:
        cancellables[request_id] = cancellable
    try:
        with cancellable:
            result = dispatch(required(request, "operation"), request.get("params") or {})
        emit({"id": request_id, "result": result})
    except Exception as error:
        emit({"id": request_id, "error": {"type": type(error).__name__, "message": str(error)}})
    finally:
        with state_lock:
            cancellables.pop(request_id, None)


def main() -> None:
    try:
        for raw_line in sys.stdin:
            request = None
            try:
                request = json.loads(raw_line)
                if "cancel" in request:
                    with state_lock:
                        cancellable = cancellables.get(int(request["cancel"]))
                    if cancellable is not None:
                        cancellable.cancel()
                    continue
                thread = threading.Thread(target=run_request, args=(request,))
                thread.start()
            except Exception as error:
                emit({"id": request.get("id", -1) if isinstance(request, dict) else -1, "error": {
                    "type": type(error).__name__, "message": str(error)
                }})
    finally:
        dispose_all()


if __name__ == "__main__":
    main()
