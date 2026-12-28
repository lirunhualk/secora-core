import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .files import inspect_path
from .models import LEVELS
from .policy import exit_code
from .reporting import render_html, render_text
from .scanner import scan


def directory(value: str) -> Path:
    path = Path(value).expanduser().absolute()
    try:
        inspect_path(path)
        if not path.is_dir():
            raise OSError
    except OSError:
        raise argparse.ArgumentTypeError("请指定有效的本地实际目录，避开链接") from None
    return path


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="secora", description="本机只读安全检查")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(required=True, dest="command")
    commands.add_parser("mcp", help="启动只读 MCP 标准输入输出服务")
    check = commands.add_parser("scan", help="执行本机检查")
    check.add_argument("--project", type=directory, help="额外检查指定项目的配置")
    check.add_argument("--codex-home", type=directory, help="显式指定 Codex 配置和 Skills 的实际目录")
    check.add_argument("--format", choices=("text", "json", "html"), default="text")
    check.add_argument("--output", "-o", type=Path, help="新建报告文件，拒绝覆盖已有文件")
    check.add_argument("--fail-on", choices=LEVELS, help="发现指定或更高风险时返回 1")
    check.add_argument("--require-complete", action="store_true", help="未确认或跳过检查时返回 2")
    args = parser.parse_args(argv)
    if args.command == "mcp":
        from .mcp import main as serve
        return serve()
    data = scan(project=args.project, codex_home=args.codex_home)
    if args.format == "json":
        result = json.dumps(data, ensure_ascii=False, indent=2)
    else:
        result = (render_html if args.format == "html" else render_text)(data)
    if args.output:
        try:
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(result + "\n")
        except OSError:
            parser.error("无法新建报告，请确认目录可写且文件尚不存在")
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        print(result)
    return exit_code(data, args.fail_on, args.require_complete)
