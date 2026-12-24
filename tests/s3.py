#!/usr/bin/env python3
"""As much of S3 as `aromnt upload` uses, for tests/upload.sh. Objects go to files.

usage: s3.py DIR SECONDS_PER_PART     prints its port
"""
import base64, hashlib, http.server, json, os, re, socketserver, sys, threading, time, urllib.parse

root, delay = sys.argv[1], float(sys.argv[2])
lock, uploads, objects = threading.Lock(), {}, {}


def sha(b):
    return base64.b64encode(hashlib.sha256(b).digest()).decode()


class S3(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def answer(self, code, body="", **headers):
        body = body.encode()
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        if self.command != "HEAD" or "Content_Length" not in headers:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def error(self, code, name):
        self.answer(code, f"<Error><Code>{name}</Code><Message>test</Message></Error>")

    def allowed(self, key):
        old = objects.get(key)
        if self.headers.get("If-None-Match") == "*":
            return old is None
        # Every write must have a condition.
        return old is not None and self.headers.get("If-Match") == old["etag"]

    def store(self, key, data, meta):
        etag = '"%s"' % hashlib.md5(data + os.urandom(4)).hexdigest()
        path = os.path.join(root, key)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        objects[key] = {"etag": etag, "size": len(data), "sha256": meta}
        return etag

    def handle_any(self):
        url = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True))
        bucket, _, key = urllib.parse.unquote(url.path).lstrip("/").partition("/")
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        what = q.get("x-id") or self.command
        with lock, open(os.path.join(root, "log"), "a") as f:
            f.write(f"{what} {key} {q.get('partNumber', '')}\n")
        if "AWS4-HMAC-SHA256 Credential=test-key/" not in self.headers.get("Authorization", ""):
            return self.error(403, "InvalidAccessKeyId")
        if bucket != "test-bucket":
            return self.error(404, "NoSuchBucket")
        meta = self.headers.get("x-amz-meta-sha256")
        if self.command == "HEAD":
            if not key:
                return self.answer(200, x_amz_bucket_region="eu-west-1")
            # The client has to have followed that.
            if "/eu-west-1/s3/" not in self.headers["Authorization"]:
                return self.answer(400)
            o = objects.get(key)
            if not o:
                return self.answer(404)
            extra = {"x_amz_meta_sha256": o["sha256"]} if o["sha256"] else {}
            return self.answer(200, ETag=o["etag"], Content_Length=str(o["size"]), **extra)
        if self.command == "DELETE":
            return self.error(403, "AccessDenied")  # as for a key that may only write
        if self.command == "POST" and "uploads" in q:
            uid = os.urandom(8).hex()
            uploads[uid] = {"key": key, "meta": meta, "parts": {}}
            return self.answer(200, f"<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>")
        if "uploadId" in q and uploads.get(q["uploadId"], {}).get("key") != key:
            return self.error(404, "NoSuchUpload")
        if self.command == "PUT":
            if self.headers.get("x-amz-checksum-sha256") != sha(body):
                return self.error(400, "BadDigest")
            if "partNumber" in q:
                time.sleep(delay)
                etag = '"%s"' % hashlib.md5(body).hexdigest()
                with lock:
                    uploads[q["uploadId"]]["parts"][int(q["partNumber"])] = (etag, body)
                return self.answer(200, ETag=etag)
            with lock:
                if not self.allowed(key):
                    return self.error(412, "PreconditionFailed")
                return self.answer(200, ETag=self.store(key, body, meta))
        if self.command == "POST" and "uploadId" in q:
            u = uploads[q["uploadId"]]
            named = [
                (int(re.search(r"<PartNumber>(\d+)<", p)[1]), re.search(r"<ETag>(.*?)</", p)[1].replace("&quot;", '"'),
                 re.search(r"<ChecksumSHA256>(.*?)</", p)[1])
                for p in re.findall(r"<Part>(.*?)</Part>", body.decode(), re.S)
            ]
            right = [(n, e, sha(b)) for n, (e, b) in sorted(u["parts"].items())]
            if named != right or [n for n, *_ in named] != list(range(1, len(named) + 1)):
                return self.error(400, "InvalidPart")
            if any(len(b) < 5 << 20 for _, (_, b) in sorted(u["parts"].items())[:-1]):
                return self.error(400, "EntityTooSmall")
            with lock:
                if not self.allowed(key):
                    return self.error(412, "PreconditionFailed")
                etag = self.store(key, b"".join(b for _, (_, b) in sorted(u["parts"].items())), u["meta"])
                del uploads[q["uploadId"]]
            quoted = etag.replace('"', "&quot;")
            return self.answer(200, f"<CompleteMultipartUploadResult><ETag>{quoted}</ETag></CompleteMultipartUploadResult>")
        self.error(405, "MethodNotAllowed")

    do_GET = do_PUT = do_POST = do_HEAD = do_DELETE = handle_any


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):  # Python 3.6 has no ready one
    daemon_threads = True

    def handle_error(self, request, address):
        if not isinstance(sys.exc_info()[1], ConnectionError):  # the test kills clients
            super().handle_error(request, address)


server = Server(("127.0.0.1", 0), S3)
print(server.server_port, flush=True)
server.serve_forever()
