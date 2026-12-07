import sys
from enum import Enum, auto
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rendering import render_pseudo_c_lines


class TokenType(Enum):
    TextToken = auto()
    CommentToken = auto()
    TagToken = auto()


class FakeToken:
    def __init__(self, token_type: TokenType, text: str) -> None:
        self.type = token_type
        self.text = text


class FakeLine:
    def __init__(self, tokens: list[FakeToken], tags=None) -> None:
        self.tokens = tokens
        self.tags = [] if tags is None else tags


def test_tag_comments_and_icons_are_excluded_without_losing_code() -> None:
    lines = [
        FakeLine([FakeToken(TokenType.TextToken, 'uint64_t parse(void)')]),
        FakeLine([
            FakeToken(TokenType.TagToken, 'ASSSS'),
            FakeToken(TokenType.CommentToken, '// [bughunter] parser_entry'),
        ], tags=[object()]),
        FakeLine([
            FakeToken(TokenType.TagToken, 'ASSSS'),
            FakeToken(TokenType.TextToken, '{'),
        ], tags=[object()]),
        FakeLine([FakeToken(TokenType.TextToken, '    return 0;')]),
        FakeLine([FakeToken(TokenType.TextToken, '}')]),
    ]

    assert render_pseudo_c_lines(lines) == (
        'uint64_t parse(void)\n{\n    return 0;\n}')


def test_function_declaration_is_kept_before_tailcall_body() -> None:
    lines = [
        FakeLine([FakeToken(TokenType.TextToken, 'int64_t BIO_ctrl(void)')]),
        FakeLine([FakeToken(TokenType.TextToken, '{')]),
        FakeLine([FakeToken(TokenType.CommentToken, '    /* tailcall */')]),
        FakeLine([FakeToken(TokenType.TextToken, '    return BIO_ctrl();')]),
        FakeLine([FakeToken(TokenType.TextToken, '}')]),
    ]

    assert render_pseudo_c_lines(lines) == (
        'int64_t BIO_ctrl(void)\n{\n'
        '    /* tailcall */\n'
        '    return BIO_ctrl();\n'
        '}')


def test_ordinary_comments_are_preserved() -> None:
    lines = [
        FakeLine([FakeToken(TokenType.CommentToken, '// analyst comment')]),
        FakeLine([FakeToken(TokenType.TextToken, 'return 0;')]),
    ]

    assert render_pseudo_c_lines(lines) == '// analyst comment\nreturn 0;'


def test_non_comment_code_on_tagged_line_is_preserved() -> None:
    line = FakeLine([
        FakeToken(TokenType.TextToken, 'return 0; '),
        FakeToken(TokenType.CommentToken, '// analyst comment'),
    ], tags=[object()])

    assert render_pseudo_c_lines([line]) == 'return 0; // analyst comment'
