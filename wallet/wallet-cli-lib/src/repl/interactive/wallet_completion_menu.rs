// Copyright (c) 2026 RBB S.r.l
// opensource@mintlayer.org
// SPDX-License-Identifier: MIT
// Licensed under the MIT License;
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://github.com/mintlayer/mintlayer-core/blob/master/LICENSE
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::ops::Range;

use reedline::{
    ColumnarMenu, Completer, Editor, Menu, MenuBuilder, MenuEvent, Painter, Suggestion,
    UndoBehavior,
};

/// Reedline 0.38 gives menu completers only the text before the cursor. Pass
/// through the full buffer so accepting a suggestion can replace the token
/// under the cursor without duplicating its suffix.
struct FullBufferCompleter<'a> {
    buffer: Option<String>,
    completer: &'a mut dyn Completer,
}

impl<'a> FullBufferCompleter<'a> {
    fn new(editor: &Editor, completer: &'a mut dyn Completer) -> Self {
        Self {
            buffer: editor.get_selection().is_none().then(|| editor.get_buffer().to_owned()),
            completer,
        }
    }
}

impl Completer for FullBufferCompleter<'_> {
    fn complete(&mut self, _prefix: &str, pos: usize) -> Vec<Suggestion> {
        self.buffer
            .as_ref()
            .map_or_else(Vec::new, |buffer| self.completer.complete(buffer, pos))
    }

    fn complete_with_base_ranges(
        &mut self,
        prefix: &str,
        pos: usize,
    ) -> (Vec<Suggestion>, Vec<Range<usize>>) {
        let suggestions = self.complete(prefix, pos);
        // ColumnarMenu uses the base range to split the displayed suggestion.
        // Only the prefix matches, even if acceptance replaces a longer token.
        let mut ranges: Vec<_> = suggestions
            .iter()
            .map(|suggestion| suggestion.span.start..suggestion.span.end.min(pos))
            .collect();
        ranges.dedup();
        (suggestions, ranges)
    }
}

pub(super) struct WalletCompletionMenu(ColumnarMenu);

impl WalletCompletionMenu {
    pub(super) fn new(name: &str) -> Self {
        Self(ColumnarMenu::default().with_name(name))
    }
}

impl Menu for WalletCompletionMenu {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn indicator(&self) -> &str {
        self.0.indicator()
    }

    fn is_active(&self) -> bool {
        self.0.is_active()
    }

    fn menu_event(&mut self, event: MenuEvent) {
        self.0.menu_event(event);
    }

    fn can_quick_complete(&self) -> bool {
        self.0.can_quick_complete()
    }

    fn can_partially_complete(
        &mut self,
        values_updated: bool,
        editor: &mut Editor,
        completer: &mut dyn Completer,
    ) -> bool {
        // Leave selections and inline edits untouched until the user edits
        // or explicitly selects a completion.
        editor.get_selection().is_none()
            && editor.line_buffer().insertion_point() == editor.get_buffer().len()
            && self.0.can_partially_complete(values_updated, editor, completer)
    }

    fn update_values(&mut self, editor: &mut Editor, completer: &mut dyn Completer) {
        let mut completer = FullBufferCompleter::new(editor, completer);
        self.0.update_values(editor, &mut completer);
    }

    fn update_working_details(
        &mut self,
        editor: &mut Editor,
        completer: &mut dyn Completer,
        painter: &Painter,
    ) {
        let mut completer = FullBufferCompleter::new(editor, completer);
        self.0.update_working_details(editor, &mut completer, painter);
    }

    fn replace_in_buffer(&self, editor: &mut Editor) {
        // Reedline's replacement keeps the selection anchor unchanged. Refuse
        // to edit an active selection rather than leaving an invalid offset.
        if editor.get_selection().is_some() {
            return;
        }
        if let Some(suggestion) = self.get_values().first() {
            // All wallet suggestions at a cursor position use the same span.
            // Reedline adjusts the caret by the length delta on acceptance;
            // starting it at the old span end puts it at the new span end.
            let end = suggestion.span.end;
            if end > editor.line_buffer().insertion_point() {
                editor.edit_buffer(
                    |buffer| buffer.set_insertion_point(end),
                    UndoBehavior::MoveCursor,
                );
            }
        }
        self.0.replace_in_buffer(editor);
    }

    fn menu_required_lines(&self, terminal_columns: u16) -> u16 {
        self.0.menu_required_lines(terminal_columns)
    }

    fn menu_string(&self, available_lines: u16, use_ansi_coloring: bool) -> String {
        self.0.menu_string(available_lines, use_ansi_coloring)
    }

    fn min_rows(&self) -> u16 {
        self.0.min_rows()
    }

    fn get_values(&self) -> &[Suggestion] {
        self.0.get_values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repl::interactive::wallet_completions::WalletCompletions;

    #[test]
    fn accepting_a_menu_completion_replaces_the_suffix_and_preserves_later_args() {
        let grammar = clap::Command::new("repl").subcommand(clap::Command::new("status"));
        let mut completer = WalletCompletions::new(grammar);
        let mut menu = WalletCompletionMenu::new("completion");
        let mut editor = Editor::default();
        editor.edit_buffer(
            |buffer| {
                buffer.set_buffer("stattuss extra".to_owned());
                buffer.set_insertion_point("st".len());
            },
            UndoBehavior::CreateUndoPoint,
        );

        assert!(!menu.can_partially_complete(false, &mut editor, &mut completer));
        assert_eq!(editor.get_buffer(), "stattuss extra");
        menu.update_values(&mut editor, &mut completer);
        assert_eq!(menu.get_values().len(), 1);
        assert!(!menu.menu_string(8, true).is_empty());
        menu.replace_in_buffer(&mut editor);
        assert_eq!(editor.get_buffer(), "status extra");
        assert_eq!(editor.line_buffer().insertion_point(), "status".len());
    }
}
