//! Owner-scoped text snippets. The Server only stores and returns the text.
//! Neither the inventory API nor a session grant sends it to a terminal.

use crate::{
    error::{Error, Result},
    inventory::Entry,
    validation::label,
};
use icu_properties::{
    CodePointMapData, CodePointSetData,
    props::{DefaultIgnorableCodePoint, GeneralCategory},
};
use rusqlite::{Row, Transaction, params};
use serde::{Deserialize, Serialize};

const MAX_SNIPPETS: i64 = 500;
const MAX_COMMAND_BYTES: usize = 2048;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snippet {
    name: String,
    command: String,
}

fn hidden_or_control(c: char) -> bool {
    use GeneralCategory::{Control, Format, LineSeparator, ParagraphSeparator};
    matches!(
        CodePointMapData::<GeneralCategory>::new().get(c),
        Control | Format | LineSeparator | ParagraphSeparator
    ) || CodePointSetData::new::<DefaultIgnorableCodePoint>().contains(c)
}

impl Entry for Snippet {
    const SELECT: &'static str = "SELECT id, version, name, command FROM snippets";
    const DELETE: &'static str = "DELETE FROM snippets WHERE owner_id=? AND id=? AND version=?";

    fn decode(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            name: row.get("name")?,
            command: row.get("command")?,
        })
    }

    fn normalize(mut self) -> Result<Self> {
        // Validate the original text before trimming the display name. Never
        // normalize or trim terminal text, including intentional leading spaces.
        if self.command.len() > MAX_COMMAND_BYTES
            || self.command.trim().is_empty()
            || self
                .command
                .chars()
                .chain(self.name.chars())
                .any(hidden_or_control)
        {
            return Err(Error::InvalidInput);
        }
        self.name = label(&self.name, 1, 80)?;
        Ok(self)
    }

    fn write(
        &self,
        tx: &Transaction<'_>,
        owner: &str,
        id: &str,
        version: Option<i64>,
    ) -> Result<()> {
        if let Some(old) = version {
            if tx.execute(
                "UPDATE snippets SET name=?,command=?,version=version+1
                 WHERE owner_id=? AND id=? AND version=? AND version < 9007199254740991",
                params![self.name, self.command, owner, id, old],
            )? != 1
            {
                return Err(Error::VersionConflict);
            }
        } else if tx.execute(
            "INSERT INTO snippets (owner_id,id,name,command)
             SELECT ?,?,?,? WHERE (SELECT count(*) FROM snippets WHERE owner_id=?) < ?",
            params![owner, id, self.name, self.command, owner, MAX_SNIPPETS],
        )? != 1
        {
            return Err(Error::SnippetLimit);
        }
        Ok(())
    }
}
