//! A note rendered as HTML for the clipboard, so pasting one into Word, Gmail
//! or a docs editor arrives formatted. The Markdown still goes on alongside it
//! as plain text: that is what a plain-text field, a terminal and Cliptack's own
//! capture read.

use pulldown_cmark::{html, Event, Options, Parser, Tag, TagEnd};

/// The GitHub flavour the note editor writes: tables, strikethrough and task
/// lists on top of CommonMark.
fn options() -> Options {
    Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS
}

/// Raw HTML in a note is passed through as text, not markup. The editor never
/// writes any, so whatever is there was typed as Markdown source -- and it is
/// not this function's job to hand a `<script>` or a stray `<div>` to whatever
/// the user pastes into.
pub fn render(markdown: &str) -> String {
    let parser = Parser::new_ext(markdown, options()).map(|event| match event {
        Event::Html(s) | Event::InlineHtml(s) => Event::Text(s),
        other => other,
    });
    let mut out = String::with_capacity(markdown.len() * 3 / 2);
    html::push_html(&mut out, parser);
    out
}

/// A note as readable plain text: the words without the Markdown that formats
/// them, for Ctrl+T -> Plain text. Lists keep a `- ` or `1. ` so they still read
/// as lists, and table cells are tab-separated so they land in a spreadsheet's
/// columns.
pub fn to_plain(markdown: &str) -> String {
    let mut out = String::with_capacity(markdown.len());
    // One entry per open list: the next number for an ordered one.
    let mut lists: Vec<Option<u64>> = Vec::new();
    let line_break = |out: &mut String| {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
    };

    for event in Parser::new_ext(markdown, options()) {
        match event {
            Event::Text(s) | Event::Code(s) | Event::Html(s) | Event::InlineHtml(s) => out.push_str(&s),
            Event::SoftBreak | Event::HardBreak => out.push('\n'),
            Event::TaskListMarker(done) => out.push_str(if done { "[x] " } else { "[ ] " }),
            Event::Start(Tag::List(first)) => {
                line_break(&mut out);
                lists.push(first);
            }
            Event::End(TagEnd::List(_)) => {
                lists.pop();
                if lists.is_empty() {
                    line_break(&mut out);
                    out.push('\n');
                }
            }
            Event::Start(Tag::Item) => {
                line_break(&mut out);
                out.push_str(&"  ".repeat(lists.len().saturating_sub(1)));
                match lists.last_mut() {
                    Some(Some(n)) => {
                        out.push_str(&format!("{n}. "));
                        *n += 1;
                    }
                    _ => out.push_str("- "),
                }
            }
            Event::End(TagEnd::Paragraph | TagEnd::Heading(_) | TagEnd::CodeBlock | TagEnd::BlockQuote(_)) => {
                line_break(&mut out);
                if lists.is_empty() {
                    out.push('\n');
                }
            }
            Event::End(TagEnd::TableCell) => out.push('\t'),
            Event::End(TagEnd::TableHead | TagEnd::TableRow) => {
                if out.ends_with('\t') {
                    out.pop();
                }
                out.push('\n');
            }
            Event::End(TagEnd::Table) | Event::Rule => {
                line_break(&mut out);
                out.push('\n');
            }
            _ => {}
        }
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_drops_the_markdown_but_keeps_the_shape() {
        let out = to_plain(
            "# Plan\n\nSome **bold** and `code`.\n\n- [x] done\n- ~~gone~~\n  - nested\n\n1. one\n2. two\n\n| a | b |\n|---|---|\n| 1 | 2 |",
        );
        assert_eq!(
            out,
            "Plan\n\nSome bold and code.\n\n- [x] done\n- gone\n  - nested\n\n1. one\n2. two\n\na\tb\n1\t2"
        );
    }

    #[test]
    fn plain_text_of_plain_prose_is_unchanged() {
        assert_eq!(to_plain("just words"), "just words");
        assert_eq!(to_plain(""), "");
    }

    #[test]
    fn renders_the_formatting_the_editor_writes() {
        let out = render("# Plan\n\n- [x] **done** ~~gone~~\n\n| a | b |\n|---|---|\n| 1 | 2 |");
        assert!(out.contains("<h1>Plan</h1>"));
        assert!(out.contains("<strong>done</strong>"));
        assert!(out.contains("<del>gone</del>"));
        assert!(out.contains(r#"<input disabled="" type="checkbox" checked=""/>"#));
        assert!(out.contains("<table>"));
    }

    #[test]
    fn raw_html_is_escaped_not_passed_through() {
        let out = render("hi <script>alert(1)</script>\n\n<div>block</div>");
        assert!(!out.contains("<script>"));
        assert!(!out.contains("<div>"));
        assert!(out.contains("&lt;script&gt;"));
    }
}
