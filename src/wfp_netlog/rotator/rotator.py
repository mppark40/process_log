import argparse
import datetime as dt
import os
import queue
import subprocess
import threading
import time

CSV_HEADER = "process,pid,ppid,src_ip,src_port,protocol,dst_ip,dst_port,start_ts_ms,end_ts_ms,duration_ms\n"


def next_rotation(now: dt.datetime) -> dt.datetime:
    minute = now.minute
    if minute < 30:
        return now.replace(minute=30, second=0, microsecond=0)
    return (now + dt.timedelta(hours=1)).replace(minute=0, second=0, microsecond=0)


def open_log_file(out_dir: str, now: dt.datetime):
    ts = now.strftime("%Y%m%d_%H%M")
    path = os.path.join(out_dir, f"netlog_{ts}.csv")
    f = open(path, "w", encoding="utf-8", newline="")
    f.write(CSV_HEADER)
    f.flush()
    return f


def reader_thread(proc: subprocess.Popen, q: queue.Queue):
    for line in proc.stdout:
        q.put(line)
    q.put(None)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--collector", default=None, help="Path to collector.exe")
    parser.add_argument("--out-dir", default="logs", help="Output directory")
    parser.add_argument("--unknown", default="unknown pid.txt", help="Unknown PID file name or path")
    args = parser.parse_args()

    script_dir = os.path.dirname(os.path.abspath(__file__))
    default_collector = os.path.abspath(os.path.join(script_dir, "..", "collector", "collector.exe"))
    collector_path = args.collector or default_collector

    os.makedirs(args.out_dir, exist_ok=True)

    unknown_path = args.unknown
    if unknown_path:
        if not os.path.isabs(unknown_path):
            unknown_path = os.path.join(args.out_dir, unknown_path)

    cmd = [collector_path, "--no-header"]
    if unknown_path:
        cmd += ["--unknown", unknown_path]

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )

    q = queue.Queue()
    t = threading.Thread(target=reader_thread, args=(proc, q), daemon=True)
    t.start()

    now = dt.datetime.now()
    rotate_at = next_rotation(now)
    out = open_log_file(args.out_dir, now)

    try:
        while True:
            try:
                line = q.get(timeout=0.5)
            except queue.Empty:
                line = None

            if line is None:
                if proc.poll() is not None:
                    break
            else:
                out.write(line)

            now = dt.datetime.now()
            if now >= rotate_at:
                out.flush()
                out.close()
                rotate_at = next_rotation(now)
                out = open_log_file(args.out_dir, now)

    except KeyboardInterrupt:
        pass
    finally:
        try:
            proc.terminate()
        except Exception:
            pass
        out.flush()
        out.close()


if __name__ == "__main__":
    main()
