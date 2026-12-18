"""Minimal Python client for file-gateway (works the same inside FastAPI).

Generate the stubs once (from the file_gateway folder):
    pip install grpcio grpcio-tools
    python -m grpc_tools.protoc -I proto --python_out=examples/python \
        --grpc_python_out=examples/python proto/filegateway/v1/file_gateway.proto

Usage:
    python client.py scan    <file> [--addr host:50051] [--token T]
    python client.py process <file> [--out DIR] [--dpi 200]
"""

import argparse
import os
import sys

import grpc

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from filegateway.v1 import file_gateway_pb2 as pb  # noqa: E402
from filegateway.v1 import file_gateway_pb2_grpc as pb_grpc  # noqa: E402

CHUNK = 1024 * 1024


def channel(addr: str) -> grpc.Channel:
    # Page images can be several MB when returned INLINE.
    return grpc.insecure_channel(addr, options=[("grpc.max_receive_message_length", 64 * 1024 * 1024)])


def upload(path: str, info: pb.FileInfo):
    """FileInfo first, then the file in 1 MiB chunks."""
    yield pb.UploadChunk(info=info)
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            yield pb.UploadChunk(data=chunk)


def scan(stub, path, metadata):
    info = pb.FileInfo(filename=os.path.basename(path), size_bytes=os.path.getsize(path))
    r = stub.ScanFile(upload(path, info), metadata=metadata, timeout=120)
    print(pb.Outcome.Name(r.outcome), r.message, [f.name for f in r.findings], r.error or "")
    return r


def process(stub, path, out_dir, dpi, metadata):
    info = pb.FileInfo(
        filename=os.path.basename(path),
        size_bytes=os.path.getsize(path),
        render=pb.RenderOptions(dpi=dpi, format=pb.IMAGE_FORMAT_PNG),
        output=pb.OutputOptions(mode=pb.OUTPUT_MODE_INLINE),
    )
    os.makedirs(out_dir, exist_ok=True)
    pages = []
    for ev in stub.ProcessDocument(upload(path, info), metadata=metadata, timeout=600):
        kind = ev.WhichOneof("event")
        if kind == "progress":
            print(f"  {ev.progress.stage} {ev.progress.current}/{ev.progress.total}")
        elif kind == "scan":
            print("scan:", pb.Outcome.Name(ev.scan.outcome), ev.scan.message)
            if ev.scan.outcome != pb.OUTCOME_CLEAN:
                return []
        elif kind == "page":
            p = ev.page
            name = os.path.join(out_dir, f"page-{p.number:04d}.png")
            with open(name, "wb") as f:
                f.write(p.data or b"")
            pages.append(name)
            print(f"  page {p.number}: {p.width}x{p.height} {p.size_bytes} bytes {p.object_key}")
        elif kind == "done":
            print(f"done: {ev.done.page_count} pages in {ev.done.duration_ms} ms")
    return pages


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["scan", "process", "health"])
    ap.add_argument("file", nargs="?")
    ap.add_argument("--addr", default="127.0.0.1:50051")
    ap.add_argument("--token", default=os.environ.get("GATEWAY_API_TOKEN", ""))
    ap.add_argument("--out", default="pages")
    ap.add_argument("--dpi", type=int, default=200)
    a = ap.parse_args()
    metadata = [("authorization", f"Bearer {a.token}")] if a.token else []
    stub = pb_grpc.FileGatewayStub(channel(a.addr))
    if a.command == "health":
        print(stub.Health(pb.HealthRequest(), metadata=metadata, timeout=10))
    elif a.command == "scan":
        scan(stub, a.file, metadata)
    else:
        process(stub, a.file, a.out, a.dpi, metadata)


if __name__ == "__main__":
    main()
