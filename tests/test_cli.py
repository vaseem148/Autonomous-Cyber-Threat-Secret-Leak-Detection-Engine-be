"""The command line tool, in temporary git repositories. Every secret here is made at run time."""

import ast
import json
import os
import random
import subprocess
import sys
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from app.modules.public.schemas import FindingsIn
from app.scanner import corpus, kashif

KEY = "kashif_" + "t" * 32
FINGERPRINT_KEY = bytes(range(32))


def secret(rule: str, seed: int = 1) -> str:
    return corpus.new_secret(random.Random(f"{rule}/{seed}"), rule)


def git(*arguments: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["git", *arguments],  # noqa: S607
        check=check,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def commit(message: str) -> str:
    git("add", "--all")
    git("commit", "--quiet", "--message", message)
    return git("rev-parse", "HEAD").stdout.strip()


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An empty repository that knows nothing of the settings on this computer."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.delenv("KASHIF_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    git("init", "--quiet", "--initial-branch=main")
    git("config", "user.name", "Huda")
    git("config", "user.email", "huda@falaj.example")
    return tmp_path


@dataclass
class Output:
    code: int
    out: str
    err: str

    @property
    def findings(self) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = json.loads(self.out)["findings"]
        return found


@dataclass
class Tool:
    capsys: pytest.CaptureFixture[str]
    secrets: list[str] = field(default_factory=list)

    def __call__(self, *arguments: str) -> Output:
        try:
            code = kashif.main(arguments)
        except SystemExit as stop:  # argparse leaves like this
            code = int(stop.code or 0)
        captured = self.capsys.readouterr()
        for value in self.secrets:  # holds for every output of every test
            assert value not in captured.out + captured.err
        return Output(code, captured.out, captured.err)


@pytest.fixture
def tool(capsys: pytest.CaptureFixture[str]) -> Tool:
    return Tool(capsys)


# -- folders -----------------------------------------------------------------------------------


def test_a_folder_is_read_without_ignored_binary_and_large_files(repo: Path, tool: Tool) -> None:
    token, stripe, other = secret("github_pat"), secret("stripe_live_key"), secret("npm_token")
    tool.secrets = [token, stripe, other]
    (repo / ".gitignore").write_text("local.env\n")
    (repo / "local.env").write_text(f"NPM_TOKEN={other}\n")
    (repo / "picture.bin").write_bytes(b"\0\1" + other.encode())
    (repo / "data.csv").write_text(f"NPM_TOKEN={other}\n" + "1,2\n" * 600_000)
    (repo / "deploy").mkdir()
    (repo / "deploy" / "ملف one.env").write_text(f"PORT=80\nGITHUB_TOKEN={token}\n", "utf-8")
    (repo / "windows.env").write_text(f"STRIPE_KEY={stripe}\n", "utf-16")  # as PowerShell does

    text = tool("scan", ".")
    assert text.code == 1
    assert "deploy/ملف one.env:2  GitHub token" in text.out
    assert kashif.mask_of(token) in text.out and "99% sure" in text.out
    assert "Its built-in checksum is right" in text.out
    assert "2 leaked secrets at 2 places in 3 files." in text.out
    assert "\x1b[" not in text.out  # no colors in a pipe

    found = tool("scan", "--format", "json").findings
    assert [(f["path"], f["line"], f["rule"]) for f in found] == [
        ("deploy/ملف one.env", 2, "github_pat"),
        ("windows.env", 1, "stripe_live_key"),
    ]
    assert all(f["verdict"] == "leak" and f["probability"] > 0.9 and f["reasons"] for f in found)
    assert tool("scan", "windows.env").code == 1  # one file
    assert tool("scan", "deploy").out.count("sure") == 1


def test_options_for_the_limit_and_for_silence(repo: Path, tool: Tool) -> None:
    (repo / "settings.py").write_text('API_KEY = "your-api-key-here-1"\n')
    nothing = tool("scan")
    assert (nothing.code, nothing.out) == (0, "No leaked secrets in 1 file.\n")
    assert tool("scan", "--quiet").out == ""
    assert tool("scan", "--format", "json").findings == []
    everything = tool("scan", "--min", "0", "--quiet")
    assert everything.code == 1 and everything.out.startswith("settings.py:1  API key or secret")


def test_a_folder_outside_of_git(
    tmp_path: Path, tool: Tool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    (tmp_path / "node_modules").mkdir()
    for name in ("node_modules/a.js", "b.js"):
        (tmp_path / name).write_text(f'const token = "{secret("github_pat")}"\n')
    found = tool("scan", str(tmp_path), "--format", "json").findings
    assert [f["path"] for f in found] == ["b.js"]


def test_the_name_of_a_file_cannot_move_the_cursor() -> None:
    finding = kashif.scan_text(f"GITHUB_TOKEN={secret('github_pat')}")[0]
    text = kashif._text_report([kashif.Located(finding, "a\x1b[2Jb.py", 1)], paint=False)
    assert text.startswith("a?[2Jb.py:1  GitHub token")


# -- history -----------------------------------------------------------------------------------


def test_history_tells_who_added_a_secret_and_whether_it_is_still_there(
    repo: Path, tool: Tool
) -> None:
    gone, kept = secret("github_pat"), secret("sendgrid_key")
    tool.secrets = [gone, kept]
    (repo / "config.env").write_text("PORT=80\n")
    commit("start")
    (repo / "config.env").write_text(f"PORT=80\nHOST=api\nGITHUB_TOKEN={gone}\n")
    first = commit("add settings")
    (repo / "config.env").write_text("PORT=80\nHOST=api\n")
    git("config", "user.name", "omar@falaj.example")
    # A file with a patch in it must not be read as a patch.
    trap = f"--- a/x\n+++ b/other.env\n@@ -0,0 +1,9 @@\n+SENDGRID_KEY={kept}\n"
    (repo / "notes.txt").write_text(trap)
    second = commit("clean up")
    git("checkout", "--quiet", "-b", "other")
    git("mv", "notes.txt", "moved.txt")
    commit("move")

    found = tool("scan", "--history", "--format", "json")
    assert found.code == 1
    assert [
        (f["path"], f["line"], f["commit"], f["author"], f["stillThere"]) for f in found.findings
    ] == [
        ("config.env", 3, first, "Huda", False),
        ("notes.txt", 4, second, "omar", True),  # a name, never an address
    ]
    assert datetime.fromisoformat(found.findings[0]["committedAt"]).tzinfo
    text = tool("scan", "--history").out
    assert f"Added by Huda on {found.findings[0]['committedAt'][:10]} in {first[:10]}" in text
    assert "deleted, but still in the history" in text and "still in the code" in text
    assert "in 4 commits." in text
    assert tool("scan").out.count("sure") == 1  # the folder has only the one that was kept


def test_history_of_an_empty_repository(repo: Path, tool: Tool) -> None:
    assert tool("scan", "--history").out == "No leaked secrets in 0 commits.\n"


# -- before a commit ---------------------------------------------------------------------------


def test_staged_reads_only_what_is_new(repo: Path, tool: Tool) -> None:
    old, new, later = (secret("github_pat", seed) for seed in (1, 2, 3))
    tool.secrets = [old, new, later]
    (repo / "a.env").write_text(f"OLD_TOKEN={old}\n")
    commit("start")
    assert tool("scan", "--staged").code == 0
    (repo / "a.env").write_text(f"OLD_TOKEN={old}\nNEW_TOKEN={new}\n")
    git("add", "a.env")
    (repo / "a.env").write_text(f"OLD_TOKEN={old}\nNEW_TOKEN={new}\nLATER={later}\n")
    staged = tool("scan", "--staged", "--format", "json")
    assert staged.code == 1 and "git commit --no-verify" in staged.err
    assert [(f["line"], f["mask"]) for f in staged.findings] == [(2, kashif.mask_of(new))]


def test_the_hook_stops_a_commit_with_a_secret(repo: Path, tool: Tool) -> None:
    assert tool("install-hook").code == 0
    assert tool("install-hook").code == 0  # again, for a newer version
    (repo / "readme.md").write_text("Nothing to hide.\n")
    start = commit("harmless")

    token = secret("slack_bot_token")
    (repo / "bot.py").write_text(f'SLACK_TOKEN = "{token}"\n')
    git("add", "--all")
    stopped = git("commit", "--message", "bot", check=False)
    said = stopped.stdout + stopped.stderr
    assert stopped.returncode != 0 and git("rev-parse", "HEAD").stdout.strip() == start
    assert "bot.py:1  Slack token" in said and token not in said

    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\nnpm test\n")
    refused = tool("install-hook")
    assert refused.code == 2 and "There is a hook already" in refused.err
    assert hook.read_text() == "#!/bin/sh\nnpm test\n"


# -- wrong commands ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "arguments",
    [
        (),
        ("scan", "no-such-folder"),
        ("scan", "--min", "7"),
        ("scan", "--history", "--staged"),
        ("scan", "--format", "xml"),
        ("scan", "--upload", "http://kashif.example", "--key", KEY),  # not encrypted
        ("scan", "--upload", "https://user:pass@kashif.example", "--key", KEY),
        ("scan", "--upload", "http://localhost:1"),  # no key
    ],
)
def test_wrong_commands_end_with_2(repo: Path, tool: Tool, arguments: tuple[str, ...]) -> None:
    wrong = tool(*arguments)
    assert wrong.code == 2 and wrong.err
    assert "Traceback" not in wrong.err and KEY not in wrong.err


def test_history_and_hooks_need_a_repository(
    repo: Path, tool: Tool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_DIR", str(repo / "nowhere"))
    for arguments in (("scan", "--history"), ("scan", "--staged"), ("install-hook",)):
        wrong = tool(*arguments)
        assert wrong.code == 2 and "not a git repository" in wrong.err


# -- uploads -----------------------------------------------------------------------------------


@dataclass
class Server:
    url: str = ""
    status: int = 200
    requests: list[tuple[str, str, bytes]] = field(default_factory=list)

    def bodies(self) -> list[dict[str, Any]]:
        return [json.loads(body) for path, _, body in self.requests if path == "/api/findings"]


@pytest.fixture
def server() -> Iterator[Server]:
    state = Server()

    class Handler(BaseHTTPRequestHandler):
        def answer(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            state.requests.append((self.path, self.headers["Authorization"], body))
            self.send_response(state.status)
            if state.status == 302:
                self.send_header("Location", f"{state.url}/stolen")
            self.end_headers()
            config = {"fingerprintKey": FINGERPRINT_KEY.hex(), "repository": None}
            stored = {"stored": 1, "new": 1, "cases": [7]}
            error = {"error": {"code": "X", "message": "No."}}
            ok = config if self.path == "/api/cli/config" else stored
            self.wfile.write(json.dumps(ok if state.status == 200 else error).encode())

        do_GET = do_POST = answer  # noqa: N815

        def log_message(self, *_: object) -> None:
            pass

    http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    state.url = f"http://127.0.0.1:{http.server_port}"
    threading.Thread(target=http.serve_forever, daemon=True).start()
    yield state
    http.shutdown()
    http.server_close()


def test_an_upload_contains_fingerprints_and_never_a_secret(
    repo: Path, tool: Tool, server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    token, address = secret("github_pat"), secret("database_url")
    tool.secrets = [token, address, KEY]
    (repo / "live.env").write_text(f"GITHUB_TOKEN={token}\nDATABASE_URL={address}\n")
    commit("settings")
    login = "https://huda:pass-word@git.example/falaj/dispatch-api.git"
    git("remote", "add", "origin", login)
    monkeypatch.setenv("KASHIF_KEY", KEY)
    monkeypatch.setattr(kashif, "_BATCH", 1)

    sent = tool("scan", "--history", "--upload", server.url + "/")
    assert sent.code == 1 and "Sent 2 findings of falaj/dispatch-api, 2 of them new." in sent.err
    assert {key for _, key, _ in server.requests} == {f"Bearer {KEY}"}
    everything = b"".join(body for _, _, body in server.requests).decode()
    password = kashif.scan_text(address)[0].secret
    for private in (token, address, password, "pass-word", "@falaj.example"):
        assert private not in everything

    bodies = server.bodies()
    assert len(bodies) == 2  # one finding in each request
    rows = [FindingsIn.model_validate(body).findings[0] for body in bodies]  # what the API takes
    assert [row.rule for row in rows] == ["github_pat", "database_url"]
    assert rows[0].fingerprint == kashif.fingerprint(token, FINGERPRINT_KEY)
    assert (rows[0].author, rows[0].line, rows[0].still_there) == ("Huda", 1, True)
    names = "rule mask fingerprint path line commit author committedAt stillThere layers facts"
    assert set(bodies[0]["findings"][0]) == {*names.split(), "probability", "reasons"}


@pytest.mark.parametrize(("status", "told"), [(401, "does not know this key"), (500, "No.")])
def test_a_server_that_refuses(
    repo: Path, tool: Tool, server: Server, status: int, told: str
) -> None:
    tool.secrets = [KEY]
    server.status = status
    refused = tool("scan", "--upload", server.url, "--key", KEY)
    assert refused.code == 2 and f"The server answered {status}." in refused.err
    assert told in refused.err


def test_the_key_does_not_follow_a_redirect(repo: Path, tool: Tool, server: Server) -> None:
    server.status = 302
    assert tool("scan", "--upload", server.url, "--key", KEY).code == 2
    assert [path for path, _, _ in server.requests] == ["/api/cli/config"]


# -- one file for everybody --------------------------------------------------------------------


def test_the_tool_is_one_file_for_python_39_without_packages(tmp_path: Path) -> None:
    source = Path(kashif.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 9))
    modules = {
        name.partition(".")[0]
        for node in ast.walk(tree)
        for name in (
            [alias.name for alias in node.names]
            if isinstance(node, ast.Import)
            else [node.module or "app"]
            if isinstance(node, ast.ImportFrom)
            else []
        )
    }
    assert modules <= sys.stdlib_module_names

    copy = tmp_path / "kashif.py"
    copy.write_text(source, encoding="utf-8")
    (tmp_path / "ملف.env").write_text(f"GITHUB_TOKEN={secret('github_pat')}\n", encoding="utf-8")
    # A pipe on Windows has 256 letters unless the tool asks for more.
    alone = subprocess.run(  # noqa: S603
        [sys.executable, "-I", str(copy), "scan", str(tmp_path / "ملف.env")],
        capture_output=True,
        check=False,
        env={k: v for k, v in os.environ.items() if not k.startswith("PYTHON")},
    )
    assert alone.returncode == 1 and "ملف.env:1  GitHub token" in alone.stdout.decode("utf-8")
