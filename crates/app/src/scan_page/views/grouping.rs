//! Grouping of a report (computed when the report changes) and the
//! flattened row list the table draws (computed when the filters, the order
//! or the open groups change). Drawing a frame only looks up rows.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use rustclean_core::{Candidate, SafetyClass};

use super::{GroupBy, Heading};
use crate::scan_page::stats::{ClassTallies, Sort};
use crate::widgets;

/// A group as the whole report has it, whatever the filters show.
#[derive(Debug)]
pub(in crate::scan_page) struct GroupInfo {
    /// Unique in the report; remembers which groups the user opened.
    pub key: String,
    pub title: String,
    pub icon: &'static str,
    pub section: Option<usize>,
    pub detail: String,
    pub classes: ClassTallies,
}

#[derive(Debug, Default)]
pub(in crate::scan_page) struct Grouping {
    pub groups: Vec<GroupInfo>,
    pub sections: Vec<Heading>,
    /// For each candidate, its index in `groups`.
    group_of: Vec<usize>,
}

impl Grouping {
    pub fn of(by: &GroupBy, candidates: &[Candidate], home: &Path) -> Self {
        let mut out = Grouping::default();
        let mut sections: HashMap<String, usize> = HashMap::new();
        let mut groups: HashMap<String, usize> = HashMap::new();
        let mut members: Vec<Vec<&Candidate>> = Vec::new();
        for c in candidates {
            let place = (by.place)(c);
            let section = place.section.map(|h| {
                *sections.entry(h.title.clone()).or_insert_with(|| {
                    out.sections.push(h);
                    out.sections.len() - 1
                })
            });
            let key = format!(
                "{}\u{1}{}",
                section.map_or("", |s| out.sections[s].title.as_str()),
                place.key
            );
            let at = *groups.entry(key.clone()).or_insert_with(|| {
                out.groups.push(GroupInfo {
                    key,
                    title: place.title,
                    icon: place.icon,
                    section,
                    detail: String::new(),
                    classes: ClassTallies::default(),
                });
                members.push(Vec::new());
                out.groups.len() - 1
            });
            out.groups[at].classes.add(c.class, c.disk_usage);
            members[at].push(c);
            out.group_of.push(at);
        }
        for (g, files) in out.groups.iter_mut().zip(&members) {
            g.detail = (by.detail)(files, home);
        }
        out
    }
}

/// A group with the files the filters currently show.
#[derive(Debug)]
pub(in crate::scan_page) struct ShownGroup {
    /// Index into [`Grouping::groups`].
    pub group: usize,
    /// In list order.
    pub members: Vec<usize>,
    pub classes: ClassTallies,
    pub in_use: bool,
    pub open: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::scan_page) enum Row {
    Section {
        section: usize,
        bytes: u64,
    },
    /// Index into [`Arranged::groups`].
    Group(usize),
    File(usize),
}

#[derive(Debug, Default)]
pub(in crate::scan_page) struct Arranged {
    pub groups: Vec<ShownGroup>,
    pub rows: Vec<Row>,
}

impl Arranged {
    /// Puts the filtered, sorted `visible` files into groups and reorders
    /// `visible` to match what is drawn, so stepping through file details
    /// follows the screen. `force_open` shows every match during a search.
    pub fn new(
        by: &GroupBy,
        grouping: &Grouping,
        candidates: &[Candidate],
        visible: &mut Vec<usize>,
        sort: Sort,
        flipped: &HashSet<String>,
        force_open: bool,
    ) -> Self {
        let mut at: HashMap<usize, usize> = HashMap::new();
        let mut groups: Vec<ShownGroup> = Vec::new();
        for &i in visible.iter() {
            let group = grouping.group_of[i];
            let n = *at.entry(group).or_insert_with(|| {
                groups.push(ShownGroup {
                    group,
                    members: Vec::new(),
                    classes: ClassTallies::default(),
                    in_use: false,
                    open: false,
                });
                groups.len() - 1
            });
            let c = &candidates[i];
            let g = &mut groups[n];
            g.members.push(i);
            g.classes.add(c.class, c.disk_usage);
            g.in_use |= widgets::in_use(c);
        }
        // The kept copy leads its set, whatever the order.
        if by.copies {
            for g in &mut groups {
                g.members
                    .sort_by_key(|&i| candidates[i].class != SafetyClass::Protected);
            }
        }
        // What "size" means for a group: for copies, what could be freed.
        let weight = |g: &ShownGroup| {
            let c = &grouping.groups[g.group].classes;
            if by.copies {
                c.selectable().bytes
            } else {
                g.classes.total().bytes
            }
        };
        let title = |g: &ShownGroup| grouping.groups[g.group].title.to_lowercase();
        match sort {
            Sort::Largest => groups.sort_by_key(|g| Reverse(weight(g))),
            Sort::Smallest => groups.sort_by_key(weight),
            // Set numbers are not names: "Set 10" would come before "Set 2".
            Sort::NameAz if !by.copies => groups.sort_by_cached_key(title),
            Sort::NameZa if !by.copies => groups.sort_by_cached_key(|g| Reverse(title(g))),
            // Already in order of each group's first file.
            _ => {}
        }
        // Sections in the order of their groups: by combined size for the
        // size orders, otherwise by their first group.
        let section_of = |g: &ShownGroup| grouping.groups[g.group].section;
        let mut section_bytes: HashMap<usize, u64> = HashMap::new();
        let mut order: Vec<Option<usize>> = Vec::new();
        for g in &groups {
            let s = section_of(g);
            if let Some(s) = s {
                *section_bytes.entry(s).or_default() += g.classes.total().bytes;
            }
            if !order.contains(&s) {
                order.push(s);
            }
        }
        let bytes_of = |s: &Option<usize>| s.map_or(0, |s| section_bytes[&s]);
        match sort {
            Sort::Largest => order.sort_by_key(|s| Reverse(bytes_of(s))),
            Sort::Smallest => order.sort_by_key(bytes_of),
            _ => {}
        }
        groups.sort_by_key(|g| order.iter().position(|s| *s == section_of(g)));

        let only_one = groups.len() == 1;
        let mut rows = Vec::new();
        let mut section = None;
        visible.clear();
        for (n, g) in groups.iter_mut().enumerate() {
            let info = &grouping.groups[g.group];
            g.open = force_open || only_one || (by.open_by_default != flipped.contains(&info.key));
            if info.section != section {
                section = info.section;
                if let Some(s) = section {
                    rows.push(Row::Section {
                        section: s,
                        bytes: section_bytes[&s],
                    });
                }
            }
            rows.push(Row::Group(n));
            if g.open {
                rows.extend(g.members.iter().map(|&i| Row::File(i)));
            }
            visible.extend_from_slice(&g.members);
        }
        Self { groups, rows }
    }
}
