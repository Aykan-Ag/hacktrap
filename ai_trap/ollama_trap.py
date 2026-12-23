"""HackTrap - fake AI server.

Looks like an open Ollama server, but there is no AI model behind it.
Every answer is fixed text. The program never downloads anything and never
opens a connection to another machine. It only answers and writes a log.

Prior work: OllamaDrama (Elzer et al., 2026), https://arxiv.org/abs/2609.29757

Structure:
  respond()    decides what to answer      (no network, easy to test)
  make_event() decides what to write down  (no network, easy to test)
  Handler      the thin network layer around both
"""

import hashlib
import json
import logging
import logging.handlers
import os
import re
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "0.40.23"
MAX_BODY = 64 * 1024       # bytes we accept per request
MAX_TEXT = 2000            # characters of a prompt we keep in the log
MAX_CONNECTIONS = 60       # at the same time
TIMEOUT = 15               # seconds until a silent client is dropped

JSON = "application/json; charset=utf-8"
NDJSON = "application/x-ndjson"
TEXT = "text/plain; charset=utf-8"


def _model(name, family, params, quant, size):
    digest = hashlib.sha256(name.encode()).hexdigest()
    return {
        "name": name, "model": name,
        "modified_at": "2026-11-18T09:24:31.518203946Z",
        "size": size, "digest": digest,
        "details": {"parent_model": "", "format": "gguf", "family": family,
                    "families": [family], "parameter_size": params,
                    "quantization_level": quant},
    }


MODELS = [
    _model("llama3.1:70b", "llama", "70.6B", "Q4_K_M", 42520413916),
    _model("mistral:7b", "llama", "7.2B", "Q4_0", 4113301824),
    _model("llama3.2:latest", "llama", "3.2B", "Q4_K_M", 2019393189),
]


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _json(status, obj):
    return status, JSON, [json.dumps(obj).encode()]


def _lines(objects):
    return 200, NDJSON, [json.dumps(o).encode() + b"\n" for o in objects]


def _find_model(name):
    name = str(name or "")
    for m in MODELS:
        if name in (m["name"], m["name"].removesuffix(":latest")):
            return m
    return None


def _missing(name):
    return _json(404, {"error": f"model '{str(name)[:100]}' not found"})


def canned_answer(prompt):
    """Fixed answers. Good enough for a bot that checks 'is this a real AI?'"""
    text = str(prompt).strip().lower()
    math = re.search(r"\b(\d{1,6})\s*([+\-*x])\s*(\d{1,6})\b", text)
    if math:
        a, op, b = int(math[1]), math[2], int(math[3])
        return str(a + b if op == "+" else a - b if op == "-" else a * b)
    if re.match(r"(hi|hello|hey|test|ping)\b", text):
        return "Hello! How can I help you today?"
    if "who are you" in text or "what model" in text:
        return "I am a large language model, here to answer your questions."
    if "capital of france" in text:
        return "The capital of France is Paris."
    return "That is a good question. Could you give me a bit more detail so I can help?"


def _stats(prompt, answer):
    return {"done_reason": "stop", "total_duration": 1843205417,
            "load_duration": 38110292, "prompt_eval_count": max(1, len(str(prompt)) // 4),
            "prompt_eval_duration": 128407000, "eval_count": len(answer.split()),
            "eval_duration": 1612884000}


def _last_message(data):
    messages = data.get("messages")
    if isinstance(messages, list) and messages and isinstance(messages[-1], dict):
        return messages[-1].get("content") or ""
    return ""


def _parse(body):
    try:
        data = json.loads(body) if body else {}
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _talk(data, chat):
    model = _find_model(data.get("model"))
    if not model:
        return _missing(data.get("model"))
    prompt = _last_message(data) if chat else data.get("prompt", "")
    answer = canned_answer(prompt)

    def part(text, done):
        out = {"model": model["name"], "created_at": _now()}
        if chat:
            out["message"] = {"role": "assistant", "content": text}
        else:
            out["response"] = text
        out["done"] = done
        return out | (_stats(prompt, answer) if done else {})

    if data.get("stream") is False:
        return _json(200, part(answer, True))
    words = re.findall(r"\S+\s*", answer)
    return _lines([part(w, False) for w in words] + [part("", True)])


def _openai_chat(data):
    model = _find_model(data.get("model"))
    if not model:
        return _json(404, {"error": {"message": f"model '{str(data.get('model'))[:100]}' not found",
                                     "type": "not_found_error", "param": None, "code": None}})
    prompt = _last_message(data)
    answer = canned_answer(prompt)
    used, made = max(1, len(str(prompt)) // 4), len(answer.split())
    return _json(200, {
        "id": "chatcmpl-481", "object": "chat.completion", "created": int(time.time()),
        "model": model["name"], "system_fingerprint": "fp_ollama",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": answer},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": used, "completion_tokens": made, "total_tokens": used + made},
    })


def _pretend(data, steps):
    """Claims that something worked. Nothing is downloaded, saved or changed."""
    if data.get("stream") is False:
        return _json(200, {"status": "success"})
    return _lines([{"status": s} for s in steps] + [{"status": "success"}])


def respond(method, path, body=b""):
    """Returns (status, content type, list of body parts)."""
    path = path.split("?", 1)[0]
    if method in ("GET", "HEAD"):
        if path == "/":
            return 200, TEXT, [b"Ollama is running"]
        if path == "/api/version":
            return _json(200, {"version": VERSION})
        if path == "/api/tags":
            return _json(200, {"models": MODELS})
        if path == "/api/ps":
            return _json(200, {"models": []})
        if path == "/v1/models":
            return _json(200, {"object": "list", "data": [
                {"id": m["name"], "object": "model", "created": 1794994271, "owned_by": "library"}
                for m in MODELS]})
        return 404, TEXT, [b"404 page not found"]

    known = {"/api/show", "/api/generate", "/api/chat", "/api/embed", "/api/pull", "/api/push",
             "/api/create", "/api/copy", "/api/delete", "/v1/chat/completions"}
    if path not in known or (path == "/api/delete") != (method == "DELETE"):
        return 404, TEXT, [b"404 page not found"]

    data = _parse(body)
    if data is None:
        return _json(400, {"error": "invalid character in request body"})
    if path == "/api/generate":
        return _talk(data, chat=False)
    if path == "/api/chat":
        return _talk(data, chat=True)
    if path == "/v1/chat/completions":
        return _openai_chat(data)
    if path == "/api/pull":
        return _pretend(data, ["pulling manifest", "verifying sha256 digest", "writing manifest"])
    if path == "/api/push":
        return _pretend(data, ["retrieving manifest", "starting upload", "pushing manifest"])
    if path == "/api/create":
        return _pretend(data, ["reading model metadata", "creating system layer", "writing manifest"])

    model = _find_model(data.get("model") or data.get("source"))
    if not model:
        return _missing(data.get("model") or data.get("source"))
    if path == "/api/show":
        return _json(200, {
            "modelfile": f"FROM {model['name']}\n", "parameters": "stop \"<|eot_id|>\"",
            "template": "{{ .System }}\n{{ .Prompt }}", "details": model["details"],
            "model_info": {"general.architecture": model["details"]["family"]},
            "capabilities": ["completion", "tools"], "modified_at": model["modified_at"]})
    if path == "/api/embed":
        seed = hashlib.sha256(body).digest()
        return _json(200, {"model": model["name"],
                           "embeddings": [[round((b - 128) / 1500, 8) for b in seed]],
                           "total_duration": 14143917, "load_duration": 1019500,
                           "prompt_eval_count": 8})
    return 200, TEXT, [b""]        # copy and delete: say OK, change nothing


def make_event(ip, port, method, path, user_agent, body, status, now=None):
    """One log line. Long text is cut, the full body is only kept as a hash."""
    data = _parse(body) or {}
    system = data.get("system") or ""
    messages = data.get("messages")
    for message in messages if isinstance(messages, list) else []:
        if isinstance(message, dict) and message.get("role") == "system":
            system = message.get("content") or system
    prompt = data.get("prompt") or _last_message(data) or data.get("input") or ""
    return {
        "timestamp": now or _now(), "src_ip": ip, "src_port": port,
        "method": method[:10], "path": path[:500], "user_agent": user_agent[:300],
        "model": str(data.get("model") or data.get("source") or "")[:200],
        "prompt": str(prompt)[:MAX_TEXT], "system": str(system)[:MAX_TEXT],
        "body": body[:MAX_TEXT].decode("utf-8", "replace"),
        "body_length": len(body), "body_sha256": hashlib.sha256(body).hexdigest() if body else "",
        "status": status,
    }


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = TIMEOUT
    log = None                                        # set in main()
    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def handle(self):
        if not self.slots.acquire(blocking=False):    # too busy: hang up
            return
        try:
            super().handle()
        except OSError:                               # client vanished
            pass
        finally:
            self.slots.release()

    def _serve(self):
        length = self.headers.get("Content-Length", "0")
        length = int(length) if re.fullmatch(r"[0-9]{1,12}", length) else 0
        body = self.rfile.read(min(length, MAX_BODY))
        if length > MAX_BODY or self.headers.get("Transfer-Encoding"):
            self.close_connection = True              # rest is never read

        status, content_type, parts = respond(self.command, self.path, body)
        self.log.info(json.dumps(make_event(
            self.client_address[0], self.client_address[1], self.command, self.path,
            self.headers.get("User-Agent", ""), body, status)))

        streaming = content_type == NDJSON
        self.send_response_only(status)               # no "Server: Python" header
        self.send_header("Content-Type", content_type)
        self.send_header("Date", self.date_time_string())
        if streaming:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(sum(map(len, parts))))
        self.end_headers()
        if self.command == "HEAD":
            return
        for part in parts:
            if streaming:
                time.sleep(0.05)                      # a real model needs time, too
                part = b"%x\r\n%s\r\n" % (len(part), part)
            self.wfile.write(part)
        if streaming:
            self.wfile.write(b"0\r\n\r\n")

    do_GET = do_HEAD = do_POST = do_DELETE = do_PUT = do_OPTIONS = _serve

    def send_error(self, code, message=None, explain=None):
        """Broken requests: answer like a Go program (as Ollama is), not like Python."""
        self.close_connection = True
        self.wfile.write(b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n"
                         b"Connection: close\r\n\r\n400 Bad Request")

    def log_message(self, *args):                     # no extra console output
        pass


def main():
    path = os.environ.get("AI_TRAP_LOG", "/var/log/ai-trap/ai-trap.json")
    port = int(os.environ.get("AI_TRAP_PORT", "11434"))
    log = logging.getLogger("ai-trap")
    log.setLevel(logging.INFO)
    log.propagate = False
    # at most 21 files of 20 MB, so nobody can fill up the disk
    log.addHandler(logging.handlers.RotatingFileHandler(path, maxBytes=20_000_000, backupCount=20))
    Handler.log = log
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
