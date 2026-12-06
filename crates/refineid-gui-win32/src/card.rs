// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
//! Card foundation: reader enumeration over PC/SC.
//! Public data only; no PIN enters this module.
use pcsc::{Context, Scope};

/// Reader names currently visible to PC/SC. Cheap; no card contact.
pub fn list_readers() -> Result<Vec<String>, String> {
    let context = Context::establish(Scope::User).map_err(|error| format!("{error:?}"))?;
    let names = context
        .list_readers_owned()
        .map_err(|error| format!("{error:?}"))?;
    Ok(names
        .iter()
        .map(|name| name.to_string_lossy().into_owned())
        .collect())
}
