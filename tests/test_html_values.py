"""Which values given to React's __html a user cannot write."""

import pytest

from core.finding import FindingStatus
from modules.analysis import AnalysisLayer
from modules.html_values import HtmlValues
from tests.test_code_context import finding

LIB = """
export const ICONS: Record<string, string> = {
  car: '<path d="M1 (2)"/>',
  "bus": `<path/>`,
};
export const MIXED = { car: icon(user) };
const TAG_ID = /^GTM-[A-Z0-9]{4,12}$/;
const LOOSE = /^GTM-.*$/;
const PART = /GTM-[A-Z]+/;
type Theme = "light" | "dark" | "auto";

export const safeId = (raw: string | null): string | null => {
  const v = parseId(raw);
  return v ?? null;
};
export function parseId(raw: string | null) {
  const v = (raw ?? "").trim();
  if (!v) return null;
  return TAG_ID.test(v) ? v : undefined;
}
export const looseId = (raw: string) => LOOSE.test(raw) ? raw : "";
export const partId = (raw: string) => PART.test(raw) ? raw : "";
export function wrongWay(raw: string) { return TAG_ID.test(raw) ? "" : raw; }
export function tagScript(id: string): string {
  if (!TAG_ID.test(id)) throw new Error("invalid");
  return "a(" + ["b;", `c('${id}')`].join("") + ")";
}
export function plainScript(id: string): string {
  return `c('${id}')`;
}
export function laterScript(id: string, more: string): string {
  if (!TAG_ID.test(id)) return "";
  id = more;
  return `c('${id}')`;
}
export function eachScript(id: string, all: string[]): string {
  if (!TAG_ID.test(id)) return "";
  return `${all.map((id) => { return id; })}`;
}
export function themeScript(theme: Theme): string {
  return `t=${JSON.stringify(theme === "auto" ? "" : theme)}`;
}
export function dataScript(data: string): string {
  return `t=${JSON.stringify(data)}`;
}
export function twoWays(id: string): string {
  if (id === "x") return id;
  return "fixed";
}
"""
PAGE = """import {{ ICONS, MIXED, safeId, looseId, partId, wrongWay, tagScript, plainScript, laterScript, eachScript, themeScript, dataScript, twoWays }} from "@/lib/page";
import {{ other }} from "some-package";
const HEAD = "<b>x</b>";
export function Page({{ user, html }}) {{
  const id = safeId(user.id);
  const name = user.name;
  let text = "a";
  return <div dangerouslySetInnerHTML={{{{ __html: {0} }}}} />;
}}
"""


@pytest.fixture
def check(tmp_path):
    def run(value, page=PAGE):
        for name, text in {"package.json": "{}", "lib/page.ts": LIB, "app/page.tsx": page.format(value)}.items():
            (tmp_path / name).parent.mkdir(exist_ok=True)
            (tmp_path / name).write_text(text, encoding="utf-8")
        return HtmlValues(tmp_path).fixed("app/page.tsx", 8)
    return run


@pytest.mark.parametrize("value", [
    "'<b>fixed</b>'", "HEAD", "HEAD + '<i/>'", "ICONS.car", 'ICONS[user.icon] ?? ""', "user.dark ? HEAD : '<i/>'",
    "`<b>${HEAD}</b>`", "id", "tagScript(id)", "tagScript(user.id)", "plainScript(id)", "plainScript('x')",
    "themeScript(user.theme)", "dataScript(HEAD)",
])
def test_fixed(check, value):
    assert check(value)


@pytest.mark.parametrize("value", [
    "user.bio", "name", "html", "text", "HEAD + user.bio", "'a'.concat(user.bio, 'b')", "`<b>${user.bio}</b>`",
    "user.dark ? HEAD : user.bio", 'ICONS[user.icon] ?? user.icon', "MIXED.car", "other(HEAD)", "marked(HEAD)",
    "plainScript(user.id)", "laterScript(id, user.id)", "eachScript(id, user.all)", "dataScript(user.bio)", "looseId(user.id)",
    "partId(user.id)", "wrongWay(user.id)", "twoWays(user.id)", "await tagScript(id)", "[user.bio].join('')", "['a'].join(user.bio)",
])
def test_a_user_could_write_it(check, value):
    assert not check(value)


@pytest.mark.parametrize("between", [
    "const Row = ({ id }) =>", "const Row = (id) =>", "const Row = id =>", "function Row({ id }) { return (", "const { id } = user;",
    "}\nfunction Row(user) {",
])
def test_the_name_means_something_else_there(check, between):
    page = PAGE.replace('let text = "a";\n  return', between.replace("{", "{{").replace("}", "}}"))
    page = page.replace("  const name = user.name;\n", "  const name = user.name;\n" + ("" if "\n" in between else "\n"))
    assert "__html" in page.format("id").splitlines()[7]
    assert not check("id", page)


def test_a_table_that_is_filled_later(check):
    assert not check("LATE.x", PAGE.replace('const HEAD = "<b>x</b>";', "const LATE = {{}}; LATE[location.hash] = location.search;"))


def test_analysis_says_why(tmp_path):
    (tmp_path / "shop").mkdir()
    (tmp_path / "shop" / "a.jsx").write_text(
        "export const A = '<b/>';\nshow({ __html: A });\nshow({ __html: user.bio });\nfunction show(user) {}\n", encoding="utf-8")
    fixed, open_ = (finding(tmp_path / "shop", f"a.jsx:{n}", "nexus-xss-react-html", 79) for n in (2, 3))
    AnalysisLayer().analyze([fixed, open_])
    assert fixed.status == FindingStatus.FALSE_POSITIVE and "fixed text" in fixed.evidence["suppressed_reason"]
    assert open_.status == FindingStatus.OPEN
