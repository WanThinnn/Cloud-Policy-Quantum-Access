"""Stream one CI check to the console and an artifact log, preserving its status."""
import argparse
from pathlib import Path
import subprocess
import sys


def run_check(log, command):
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open('w', encoding='utf-8') as report:
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, encoding='utf-8', errors='replace') as process:
            for line in process.stdout:
                report.write(line)
                report.flush()
                print(line, end='', flush=True)
            return process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command:
        parser.error('Provide a check command after --.')
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    return run_check(args.log, command)


if __name__ == '__main__':
    raise SystemExit(main())
