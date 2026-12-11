//! The item list grouped into sections, as a flat row list so it stays
//! virtual. Presentation only: classes come from `rustclean_containers`.

use egui_phosphor::regular as icon;
use rustclean_containers::{DockerItem, ItemKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Section {
    StoppedContainers,
    UnusedImages,
    BuildCache,
    Volumes,
    /// Containers and images the engine is using.
    InUse,
}

impl Section {
    pub const ALL: [Section; 5] = [
        Section::StoppedContainers,
        Section::UnusedImages,
        Section::BuildCache,
        Section::Volumes,
        Section::InUse,
    ];

    pub fn of(item: &DockerItem) -> Self {
        match item.kind {
            ItemKind::BuildCache => Section::BuildCache,
            ItemKind::Volume => Section::Volumes,
            ItemKind::Container if item.class.is_selectable() => Section::StoppedContainers,
            ItemKind::Image if item.class.is_selectable() => Section::UnusedImages,
            ItemKind::Container | ItemKind::Image => Section::InUse,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Section::StoppedContainers => "Stopped containers",
            Section::UnusedImages => "Unused images",
            Section::BuildCache => "Build cache",
            Section::Volumes => "Volumes",
            Section::InUse => "In use",
        }
    }

    /// What removing these means.
    pub fn note(self) -> &'static str {
        match self {
            Section::StoppedContainers => "Their own files and logs are lost; images stay",
            Section::UnusedImages => {
                "Pulled or built again when needed; some need their stopped containers removed first"
            }
            Section::BuildCache => "Rebuilt by the next builds; only records not in use are pruned",
            Section::Volumes => "Often databases; removed data cannot be recovered",
            Section::InUse => "Used by a container, so never offered",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Section::StoppedContainers => icon::PACKAGE,
            Section::UnusedImages => icon::STACK,
            Section::BuildCache => icon::HAMMER,
            Section::Volumes => icon::DATABASE,
            Section::InUse => icon::LOCK,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Row {
    Section {
        section: Section,
        items: usize,
        /// Size of all items listed in the section.
        bytes: u64,
        /// Size of those that may be selected.
        selectable: u64,
    },
    /// Index into the report's items.
    Item(usize),
}

/// The rows to draw: each non-empty section followed by its items.
pub(super) fn rows(items: &[DockerItem], filter: Option<ItemKind>) -> Vec<Row> {
    let mut out = Vec::new();
    for section in Section::ALL {
        let members: Vec<usize> = items
            .iter()
            .enumerate()
            .filter(|(_, i)| filter.is_none_or(|k| i.kind == k) && Section::of(i) == section)
            .map(|(n, _)| n)
            .collect();
        if members.is_empty() {
            continue;
        }
        out.push(Row::Section {
            section,
            items: members.len(),
            bytes: members.iter().map(|&n| items[n].size).sum(),
            selectable: members
                .iter()
                .filter(|&&n| items[n].class.is_selectable())
                .map(|&n| items[n].size)
                .sum(),
        });
        out.extend(members.into_iter().map(Row::Item));
    }
    out
}
