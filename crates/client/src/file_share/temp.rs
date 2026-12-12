use std::fs::File;
use std::io::{self, Write};
use std::path::PathBuf;

use getrandom::fill;

use super::error::{FileShareError, FileShareErrorCode, FileShareResult};
use super::root::LocalShareRoot;

const TEMP_FILE_ATTEMPTS: usize = 8;
const TEMP_FILE_RANDOM_BYTES: usize = 16;

/// A private, hidden upload staging file. The file is not visible through the
/// normal share namespace and is removed automatically unless it is published.
#[derive(Debug)]
pub struct TemporaryUpload {
    root: LocalShareRoot,
    file: Option<File>,
    temporary_name: String,
}

impl TemporaryUpload {
    pub fn create(root: &LocalShareRoot) -> FileShareResult<Self> {
        for _ in 0..TEMP_FILE_ATTEMPTS {
            let temporary_name = random_temporary_name()?;
            match root.create_temporary_file(&temporary_name) {
                Ok(file) => {
                    return Ok(Self {
                        root: root.clone(),
                        file: Some(file),
                        temporary_name,
                    });
                }
                Err(error) if error.code() == FileShareErrorCode::TargetExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(FileShareError::new(
            FileShareErrorCode::TempUnavailable,
            "temporary upload name collision limit was reached",
        ))
    }

    pub fn file(&self) -> &File {
        self.file
            .as_ref()
            .expect("temporary upload file is present")
    }

    pub fn file_mut(&mut self) -> &mut File {
        self.file
            .as_mut()
            .expect("temporary upload file is present")
    }

    pub fn temporary_path(&self) -> PathBuf {
        self.root.temporary_file_path(&self.temporary_name)
    }

    /// Publish the complete upload only if the target name still does not exist.
    pub fn persist_new(mut self, target: &SharedPath) -> FileShareResult<()> {
        let file = self
            .file
            .as_mut()
            .expect("temporary upload file is present");
        file.flush().map_err(|error| {
            FileShareError::io(
                FileShareErrorCode::Io,
                "temporary upload could not be flushed",
                error,
            )
        })?;
        file.sync_all().map_err(|error| {
            FileShareError::io(
                FileShareErrorCode::Io,
                "temporary upload could not be synchronized",
                error,
            )
        })?;
        self.file.take();
        self.root
            .link_temporary_file_new(&self.temporary_name, target)?;
        self.temporary_name.clear();
        Ok(())
    }
}

impl Write for TemporaryUpload {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file_mut().write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file_mut().flush()
    }
}

impl Drop for TemporaryUpload {
    fn drop(&mut self) {
        if !self.temporary_name.is_empty() {
            let _ = self.root.remove_temporary_file(&self.temporary_name);
        }
    }
}

fn random_temporary_name() -> FileShareResult<String> {
    let mut bytes = [0_u8; TEMP_FILE_RANDOM_BYTES];
    fill(&mut bytes).map_err(|error| {
        FileShareError::new(
            FileShareErrorCode::TempUnavailable,
            format!("temporary upload randomness is unavailable: {error}"),
        )
    })?;
    let mut name = String::with_capacity(2 + bytes.len() * 2);
    name.push_str("up-");
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut name, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(name)
}

use fuckipv6_common::domain::SharedPath;
