// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::iter::repeat_n;

use pulldown_cmark::{Alignment, CodeBlockKind, Event, Options, Parser, Tag, TagEnd};

use crate::error::XtaskError;

pub fn markdown_to_typst(markdown: &str) -> Result<String, XtaskError> {
    let options =
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_FOOTNOTES;
    let mut writer = Writer::default();
    for event in Parser::new_ext(markdown, options) {
        writer.event(event)?;
    }
    Ok(writer.finish())
}

// Characters that open Typst markup, code, labels, math or comments when they
// appear in prose; `/` is included because `//` starts a comment.
const SPECIALS: [char; 13] = [
    '\\', '#', '*', '_', '@', '<', '>', '[', ']', '$', '`', '~', '/',
];
// Markers that open a heading, a list or an enumeration at a line start.
const LINE_MARKERS: [char; 3] = ['=', '-', '+'];

#[must_use]
pub fn escape(text: &str) -> String {
    escape_at(text, false)
}

fn escape_at(text: &str, at_line_start: bool) -> String {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    // `12. text` at a line start would become an enumeration item.
    let numbered_dot = at_line_start && digits > 0 && text[digits..].starts_with('.');
    let mut out = String::with_capacity(text.len() + 8);
    for (index, ch) in text.char_indices() {
        let opens_block = at_line_start && index == 0 && LINE_MARKERS.contains(&ch);
        if SPECIALS.contains(&ch) || opens_block || (numbered_dot && index == digits) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn string_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn unsupported(construct: &str) -> XtaskError {
    XtaskError::Markdown(construct.to_owned())
}

fn is_url(destination: &str) -> bool {
    destination.contains("://") || destination.starts_with("mailto:")
}

// Image paths are written relative to the workspace root, which is also the
// root given to `typst compile`.
fn root_path(destination: &str) -> String {
    let mut path = destination;
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

fn language_of(info: &str) -> String {
    info.chars()
        .take_while(|ch| !ch.is_whitespace() && *ch != ',')
        .filter(|ch| ch.is_alphanumeric() || "+-_#.".contains(*ch))
        .collect()
}

struct ListState {
    start: Option<u64>,
    items: usize,
    marker_len: usize,
}

#[derive(Default)]
struct CodeBlock {
    lang: String,
    text: String,
}

struct Image {
    path: String,
    alt: String,
}

#[derive(Default)]
struct Writer {
    out: String,
    indent: String,
    lists: Vec<ListState>,
    // The marker of a list item (or a footnote label) has been written and the
    // next block continues on that same line.
    item_fresh: bool,
    at_line_start: bool,
    // Headings and table cells cannot span lines: breaks become spaces.
    single_line: usize,
    in_header: bool,
    link_wrapped: bool,
    code: Option<CodeBlock>,
    image: Option<Image>,
}

impl Writer {
    fn finish(mut self) -> String {
        if !self.out.ends_with('\n') {
            self.out.push('\n');
        }
        self.out
    }

    fn event(&mut self, event: Event<'_>) -> Result<(), XtaskError> {
        match event {
            Event::Start(tag) => self.start(tag),
            Event::End(tag) => self.end(tag),
            Event::Text(text) => {
                self.text(&text);
                Ok(())
            }
            Event::Code(code) => {
                self.inline(&format!("#raw({});", string_literal(&code)));
                Ok(())
            }
            Event::SoftBreak => {
                self.line_break("");
                Ok(())
            }
            Event::HardBreak => {
                self.line_break("\\");
                Ok(())
            }
            Event::Rule => {
                self.block_start();
                self.out.push_str("#line(length: 100%)\n");
                Ok(())
            }
            Event::FootnoteReference(label) => {
                self.inline(&format!("#super[{}];", escape(&label)));
                Ok(())
            }
            Event::Html(_) | Event::InlineHtml(_) => Ok(()),
            Event::InlineMath(_) | Event::DisplayMath(_) => Err(unsupported("math")),
            Event::TaskListMarker(_) => Err(unsupported("task list")),
        }
    }

    fn start(&mut self, tag: Tag<'_>) -> Result<(), XtaskError> {
        match tag {
            Tag::Paragraph => self.block_start(),
            Tag::Heading { level, .. } => {
                self.block_start();
                self.out.extend(repeat_n('=', level as usize));
                self.out.push(' ');
                self.single_line += 1;
            }
            Tag::BlockQuote(_) => {
                self.block_start();
                self.open("#quote(block: true)[");
            }
            Tag::CodeBlock(kind) => {
                let lang = match kind {
                    CodeBlockKind::Fenced(info) => language_of(&info),
                    CodeBlockKind::Indented => String::new(),
                };
                self.code = Some(CodeBlock {
                    lang,
                    text: String::new(),
                });
            }
            Tag::HtmlBlock => {}
            Tag::List(start) => {
                if self.lists.is_empty() {
                    self.blank_line();
                }
                self.lists.push(ListState {
                    start,
                    items: 0,
                    marker_len: 0,
                });
            }
            Tag::Item => self.item_start()?,
            Tag::FootnoteDefinition(label) => {
                self.block_start();
                self.out.push_str(&format!("#super[{}] ", escape(&label)));
                self.item_fresh = true;
            }
            Tag::Table(alignments) => self.table_start(&alignments),
            Tag::TableHead => {
                self.out.push_str(&self.indent);
                self.out.push_str("  table.header(");
                self.in_header = true;
            }
            Tag::TableRow => {
                self.out.push_str(&self.indent);
                self.out.push_str("  ");
            }
            Tag::TableCell => {
                if self.out.ends_with(',') {
                    self.out.push(' ');
                }
                self.open(if self.in_header { "[#strong[" } else { "[" });
                self.single_line += 1;
            }
            Tag::Emphasis => self.open("#emph["),
            Tag::Strong => self.open("#strong["),
            Tag::Strikethrough => self.open("#strike["),
            Tag::Link { dest_url, .. } => {
                self.link_wrapped = is_url(&dest_url);
                if self.link_wrapped {
                    self.open(&format!("#link({})[", string_literal(&dest_url)));
                }
            }
            Tag::Image { dest_url, .. } => {
                self.image = Some(Image {
                    path: root_path(&dest_url),
                    alt: String::new(),
                });
            }
            Tag::Superscript | Tag::Subscript => {
                return Err(unsupported("superscript or subscript"));
            }
            Tag::DefinitionList | Tag::DefinitionListTitle | Tag::DefinitionListDefinition => {
                return Err(unsupported("definition list"));
            }
            Tag::MetadataBlock(_) => return Err(unsupported("metadata block")),
        }
        Ok(())
    }

    fn end(&mut self, tag: TagEnd) -> Result<(), XtaskError> {
        match tag {
            TagEnd::Paragraph => self.out.push('\n'),
            TagEnd::Heading(_) => {
                self.single_line = self.single_line.saturating_sub(1);
                self.out.push('\n');
            }
            TagEnd::BlockQuote(_) => {
                self.newline();
                self.out.push_str(&self.indent);
                self.out.push_str("]\n");
            }
            TagEnd::CodeBlock => self.code_block_end()?,
            TagEnd::HtmlBlock => {}
            TagEnd::List(_) => {
                self.lists.pop();
                if self.lists.is_empty() {
                    self.newline();
                }
            }
            TagEnd::Item => self.item_end()?,
            TagEnd::FootnoteDefinition => {
                self.item_fresh = false;
                self.newline();
            }
            TagEnd::Table => {
                self.out.push_str(&self.indent);
                self.out.push_str(")\n");
            }
            TagEnd::TableHead => {
                self.out.push_str("),\n");
                self.in_header = false;
            }
            TagEnd::TableRow => self.out.push('\n'),
            TagEnd::TableCell => {
                self.single_line = self.single_line.saturating_sub(1);
                self.out
                    .push_str(if self.in_header { "];]," } else { "]," });
            }
            TagEnd::Emphasis | TagEnd::Strong | TagEnd::Strikethrough => self.close(),
            TagEnd::Link => {
                if self.link_wrapped {
                    self.close();
                    self.link_wrapped = false;
                }
            }
            TagEnd::Image => self.image_end()?,
            TagEnd::Superscript | TagEnd::Subscript => {
                return Err(unsupported("superscript or subscript"));
            }
            TagEnd::DefinitionList
            | TagEnd::DefinitionListTitle
            | TagEnd::DefinitionListDefinition => {
                return Err(unsupported("definition list"));
            }
            TagEnd::MetadataBlock(_) => return Err(unsupported("metadata block")),
        }
        Ok(())
    }

    fn text(&mut self, text: &str) {
        if let Some(code) = &mut self.code {
            code.text.push_str(text);
        } else if let Some(image) = &mut self.image {
            image.alt.push_str(text);
        } else {
            let escaped = escape_at(text, self.at_line_start);
            self.inline(&escaped);
        }
    }

    fn inline(&mut self, markup: &str) {
        self.out.push_str(markup);
        self.item_fresh = false;
        self.at_line_start = false;
    }

    fn open(&mut self, markup: &str) {
        self.out.push_str(markup);
        self.item_fresh = false;
        self.at_line_start = true;
    }

    fn close(&mut self) {
        self.inline("];");
    }

    fn line_break(&mut self, prefix: &str) {
        if self.single_line > 0 {
            self.out.push(' ');
            return;
        }
        self.out.push_str(prefix);
        self.out.push('\n');
        self.out.push_str(&self.indent);
        self.at_line_start = true;
    }

    // Nothing separates blocks at the very beginning or right after the
    // opening bracket of a content block.
    fn at_block_boundary(&self) -> bool {
        self.out.is_empty() || self.out.ends_with('[')
    }

    fn newline(&mut self) {
        if !self.at_block_boundary() && !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }

    fn blank_line(&mut self) {
        if self.at_block_boundary() || self.out.ends_with("\n\n") {
            return;
        }
        self.newline();
        self.out.push('\n');
    }

    fn block_start(&mut self) {
        if self.item_fresh {
            self.item_fresh = false;
        } else {
            self.blank_line();
            self.out.push_str(&self.indent);
        }
        self.at_line_start = true;
    }

    fn item_start(&mut self) -> Result<(), XtaskError> {
        let list = self
            .lists
            .last_mut()
            .ok_or_else(|| unsupported("list item outside a list"))?;
        let marker = match (list.start, list.items) {
            (Some(start), 0) => format!("{start}. "),
            (Some(_), _) => "+ ".to_owned(),
            (None, _) => "- ".to_owned(),
        };
        list.items += 1;
        list.marker_len = marker.len();
        if self.item_fresh {
            self.item_fresh = false;
        } else {
            self.newline();
            self.out.push_str(&self.indent);
        }
        self.open(&marker);
        self.indent.extend(repeat_n(' ', marker.len()));
        self.item_fresh = true;
        Ok(())
    }

    fn item_end(&mut self) -> Result<(), XtaskError> {
        let marker_len = self
            .lists
            .last()
            .map(|list| list.marker_len)
            .ok_or_else(|| unsupported("list item outside a list"))?;
        let kept = self.indent.len().saturating_sub(marker_len);
        self.indent.truncate(kept);
        self.item_fresh = false;
        self.newline();
        Ok(())
    }

    fn table_start(&mut self, alignments: &[Alignment]) {
        self.block_start();
        self.out.push_str("#table(\n");
        self.out.push_str(&format!(
            "{}  columns: {},\n",
            self.indent,
            alignments.len()
        ));
        if alignments
            .iter()
            .any(|alignment| *alignment != Alignment::None)
        {
            let names: Vec<&str> = alignments
                .iter()
                .map(|alignment| match alignment {
                    Alignment::None => "auto",
                    Alignment::Left => "left",
                    Alignment::Center => "center",
                    Alignment::Right => "right",
                })
                .collect();
            self.out.push_str(&format!(
                "{}  align: ({},),\n",
                self.indent,
                names.join(", ")
            ));
        }
    }

    fn code_block_end(&mut self) -> Result<(), XtaskError> {
        let code = self
            .code
            .take()
            .ok_or_else(|| unsupported("code block end without start"))?;
        // The fence must be longer than any backtick run inside the code.
        let longest_run = code
            .text
            .split(|ch: char| ch != '`')
            .map(str::len)
            .fold(2, usize::max);
        let fence = "`".repeat(longest_run + 1);
        self.block_start();
        self.out.push_str(&fence);
        self.out.push_str(&code.lang);
        self.out.push('\n');
        // Typst strips the closing fence's indentation from every line, so
        // indenting all of them keeps the code intact inside list items.
        for line in code.text.lines() {
            if !line.is_empty() {
                self.out.push_str(&self.indent);
                self.out.push_str(line);
            }
            self.out.push('\n');
        }
        self.out.push_str(&self.indent);
        self.out.push_str(&fence);
        self.out.push('\n');
        self.at_line_start = false;
        Ok(())
    }

    fn image_end(&mut self) -> Result<(), XtaskError> {
        let image = self
            .image
            .take()
            .ok_or_else(|| unsupported("image end without start"))?;
        let alt = if image.alt.is_empty() {
            String::new()
        } else {
            format!(", alt: {}", string_literal(&image.alt))
        };
        self.inline(&format!("#image({}{});", string_literal(&image.path), alt));
        Ok(())
    }
}
