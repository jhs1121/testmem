import sys

from .rpc import execute_job, serve

if __name__ == "__main__":
    if len(sys.argv) >= 5 and sys.argv[1] == "--execute-job":
        raise SystemExit(execute_job(int(sys.argv[2]), sys.argv[3], sys.argv[4]))
    if len(sys.argv) >= 4 and sys.argv[1] == "--execute-job":
        raise SystemExit(execute_job(int(sys.argv[2]), sys.argv[3], sys.stdin.read()))
    serve()
