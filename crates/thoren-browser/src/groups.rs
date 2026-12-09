//! Tab groups, as in Edge: a named, coloured run of neighbouring tabs that can be collapsed,
//! ungrouped (the tabs stay) or deleted (its tabs close).

use serde_json::{json, Value};

use crate::{item, item_x, sep, App, Mode, Tab, NEWTAB};

pub struct Group {
    pub id: u32,
    pub name: String,
    pub color: &'static str,
    pub folded: bool,
}

/// Saved name, name shown in menus, and the colour itself.
const COLORS: [(&str, &str, &str); 8] = [
    ("blue", "Blue", "#3b82f6"),
    ("purple", "Purple", "#8b5cf6"),
    ("pink", "Pink", "#ec4899"),
    ("red", "Red", "#ef4444"),
    ("orange", "Orange", "#ea7a0c"),
    ("green", "Green", "#16a34a"),
    ("teal", "Teal", "#0e9aa7"),
    ("grey", "Grey", "#64748b"),
];

/// The saved colour name if it is one of ours, otherwise the first.
pub fn color(name: &str) -> &'static str {
    COLORS.iter().find(|c| c.0 == name).unwrap_or(&COLORS[0]).0
}

fn swatch(name: &str) -> (&'static str, &'static str) {
    let c = COLORS.iter().find(|c| c.0 == name).unwrap_or(&COLORS[0]);
    (c.1, c.2)
}

/// The order that puts each group's tabs side by side, where its first one is. `of` is the group of
/// every tab, 0 for none.
fn gathered(of: &[u32]) -> Vec<usize> {
    let mut order = Vec::with_capacity(of.len());
    for (i, &g) in of.iter().enumerate() {
        if g == 0 {
            order.push(i);
        } else if !of[..i].contains(&g) {
            order.extend((i..of.len()).filter(|&j| of[j] == g));
        }
    }
    order
}

/// Which tabs would be grouped together: sites with two or more of them. `tabs` are each tab's
/// number and site; the name of each group is the site's own name.
fn by_site(tabs: &[(u32, String)]) -> Vec<(String, Vec<u32>)> {
    let mut sites: Vec<(&str, Vec<u32>)> = Vec::new();
    for (id, site) in tabs.iter().filter(|(_, site)| !site.is_empty()) {
        match sites.iter_mut().find(|(s, _)| s == site) {
            Some((_, ids)) => ids.push(*id),
            None => sites.push((site, vec![*id])),
        }
    }
    sites
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(site, ids)| {
            let mut name = site.split('.').next().unwrap_or(site).chars();
            let name = name.next().map(|c| c.to_uppercase().chain(name).collect()).unwrap_or_default();
            (name, ids)
        })
        .collect()
}

impl App {
    /// Sites that have several loose tabs. Pinned tabs and tabs already in a group stay as they are.
    pub(crate) fn site_groups(&self) -> Vec<(String, Vec<u32>)> {
        let loose: Vec<(u32, String)> = self
            .tabs
            .iter()
            .filter(|t| !t.pinned && t.group == 0 && crate::store::is_web_url(&t.url) && !crate::pages::is_internal(&t.url))
            .map(|t| (t.id, crate::guard::site(&t.url)))
            .collect();
        by_site(&loose)
    }

    pub(crate) fn group_by_site(&mut self) {
        for (name, ids) in self.site_groups() {
            let colour = self.free_colour();
            let group = self.add_group(&name, colour, false);
            for t in self.tabs.iter_mut().filter(|t| ids.contains(&t.id)) {
                t.group = group;
            }
        }
        self.tidy_groups();
        self.push_state();
    }

    /// The first colour no other group has.
    fn free_colour(&self) -> &'static str {
        let free = COLORS.iter().find(|c| !self.groups.iter().any(|g| g.color == c.0));
        free.unwrap_or(&COLORS[self.next_group as usize % COLORS.len()]).0
    }

    /// Keeps the strip in order: pinned tabs are in no group, a group's tabs sit together, and a
    /// group with no tabs is gone.
    pub(crate) fn tidy_groups(&mut self) {
        for t in &mut self.tabs {
            if t.pinned || !self.groups.iter().any(|g| g.id == t.group) {
                t.group = 0;
            }
        }
        let order = gathered(&self.tabs.iter().map(|t| t.group).collect::<Vec<_>>());
        let mut old: Vec<Option<Tab>> = std::mem::take(&mut self.tabs).into_iter().map(Some).collect();
        self.tabs = order.into_iter().filter_map(|i| old[i].take()).collect();
        let tabs = &self.tabs;
        self.groups.retain(|g| tabs.iter().any(|t| t.group == g.id));
    }

    /// A group without tabs yet.
    pub(crate) fn add_group(&mut self, name: &str, colour: &'static str, folded: bool) -> u32 {
        let id = self.next_group;
        self.next_group += 1;
        self.groups.push(Group { id, name: name.chars().take(40).collect(), color: colour, folded });
        id
    }

    fn members(&self, group: u32) -> Vec<u32> {
        self.tabs.iter().filter(|t| group != 0 && t.group == group).map(|t| t.id).collect()
    }

    pub(crate) fn new_group(&mut self, tab: u32) {
        let Some(i) = self.tab_index(tab) else { return };
        if self.tabs[i].pinned {
            return;
        }
        let colour = self.free_colour();
        let id = self.add_group("", colour, false);
        self.tabs[i].group = id;
        self.tidy_groups();
        self.push_state();
        self.name_group(id); // as in Edge, a new group asks for its name; Esc leaves it unnamed
    }

    /// Puts a tab at the end of a group, or with 0 takes it out, just after the group it leaves.
    pub(crate) fn set_group(&mut self, tab: u32, group: u32) {
        let Some(i) = self.tab_index(tab) else { return };
        let mut t = self.tabs.remove(i);
        let beside = if group != 0 { group } else { t.group };
        let at = self.tabs.iter().rposition(|x| beside != 0 && x.group == beside).map_or(i, |p| p + 1);
        t.group = group;
        self.tabs.insert(at.min(self.tabs.len()), t);
        if let Some(g) = self.groups.iter_mut().find(|g| g.id == group) {
            g.folded = false;
        }
        self.tidy_groups();
        self.push_state();
    }

    /// A tab dragged along the strip: before which tab it now is (0 for the end) and in which group.
    pub(crate) fn drop_tab(&mut self, tab: u32, before: u32, group: u32) {
        let Some(i) = self.tab_index(tab) else { return };
        let mut t = self.tabs.remove(i);
        t.group = if t.pinned { 0 } else { group };
        let pinned = self.tabs.iter().filter(|x| x.pinned).count();
        let at = self.tabs.iter().position(|x| x.id == before).unwrap_or(self.tabs.len());
        let at = if t.pinned { at.min(pinned) } else { at.max(pinned) };
        self.tabs.insert(at, t);
        self.tidy_groups();
        self.push_state();
    }

    /// The tabs stay, the group goes.
    fn ungroup(&mut self, group: u32) {
        self.groups.retain(|g| g.id != group);
        self.tidy_groups();
        self.push_state();
    }

    /// The group goes and its tabs close. Reopen closed tab brings them back.
    fn delete_group(&mut self, group: u32) {
        let ids = self.members(group);
        if ids.len() == self.tabs.len() {
            self.open_spare_tab(); // deleting the last group must not close the window
        }
        for id in ids {
            self.close_tab(id);
        }
        self.tidy_groups();
        self.push_state();
    }

    /// A new tab that gaming mode's tab limit does not refuse.
    fn open_spare_tab(&mut self) {
        let restoring = std::mem::replace(&mut self.restoring, true);
        self.open_tab(NEWTAB, false);
        self.restoring = restoring;
    }

    /// Collapses or opens a group.
    pub(crate) fn fold_group(&mut self, group: u32) {
        let Some(g) = self.groups.iter_mut().find(|g| g.id == group) else { return };
        g.folded = !g.folded;
        // The page in front cannot be hidden inside a collapsed group: go to a neighbour.
        if g.folded && self.tabs.iter().any(|t| t.id == self.active && t.group == group) {
            let shown = |t: &Tab| t.group != group && !self.groups.iter().any(|g| g.id == t.group && g.folded);
            let end = self.tabs.iter().rposition(|t| t.group == group).unwrap_or(0);
            let next = self.tabs[end..].iter().find(|t| shown(t)).or_else(|| self.tabs[..end].iter().rev().find(|t| shown(t))).map(|t| t.id);
            match next {
                Some(id) => self.select(id),
                None => self.open_spare_tab(),
            }
        }
        self.push_state();
    }

    fn new_tab_in_group(&mut self, group: u32) {
        let before = self.tabs.len();
        self.open_tab(NEWTAB, false);
        if self.tabs.len() > before {
            self.set_group(self.active, group);
        }
    }

    fn name_group(&mut self, group: u32) {
        let Some(g) = self.groups.iter().find(|g| g.id == group) else { return };
        let js = format!("showPrompt({})", json!({"group": group, "title": g.name}));
        let (w, _) = self.size();
        let (e, top) = (self.edge(), self.top_h());
        self.show_overlay(Mode::Prompt, (w / 2.0 - 190.0).max(e), e + top + 12.0, 380.0, 180.0, js);
    }

    pub(crate) fn rename_group(&mut self, group: u32, name: &str) {
        if let Some(g) = self.groups.iter_mut().find(|g| g.id == group) {
            g.name = name.trim().chars().take(40).collect();
        }
        self.push_state();
    }

    fn group_label(g: &Group) -> String {
        if g.name.is_empty() { format!("{} group", swatch(g.color).0) } else { g.name.clone() }
    }

    /// What the tab strip draws.
    pub(crate) fn groups_json(&self) -> Value {
        self.groups
            .iter()
            .map(|g| json!({"id": g.id, "name": g.name, "color": swatch(g.color).1, "folded": g.folded, "count": self.members(g.id).len()}))
            .filter(|g| g["count"] != 0)
            .collect()
    }

    /// The group lines of a tab's right-click menu.
    pub(crate) fn group_items(&self, t: &Tab) -> Vec<Value> {
        let mut items = vec![item_x("grp-new", &t.id.to_string(), "Add tab to new group", "", false, t.pinned)];
        let others: Vec<Value> = self
            .groups
            .iter()
            .filter(|g| g.id != t.group && !self.members(g.id).is_empty())
            .map(|g| item("grp-add", &format!("{}:{}", t.id, g.id), &Self::group_label(g), ""))
            .collect();
        if !others.is_empty() && !t.pinned {
            items.push(json!({"label": "Add tab to group", "sub": others}));
        }
        if t.group != 0 {
            items.push(item("grp-leave", &t.id.to_string(), "Remove from group", ""));
        }
        items
    }

    /// Right-click on a group's label.
    pub(crate) fn group_menu(&mut self, group: u32, x: f64, y: f64) {
        let Some(g) = self.groups.iter().find(|g| g.id == group) else { return };
        let (id, count) = (group.to_string(), self.members(group).len());
        let colours: Vec<Value> = COLORS.iter().map(|c| json!({"act": "grp-color", "arg": format!("{id}:{}", c.0), "label": c.1, "check": g.color == c.0})).collect();
        let delete = if count == 1 { "Delete group (closes 1 tab)".to_string() } else { format!("Delete group (closes {count} tabs)") };
        let items = vec![
            json!({"head": Self::group_label(g)}),
            item("grp-tab", &id, "New tab in group", ""),
            item("grp-rename", &id, "Rename group...", ""),
            json!({"label": "Colour", "sub": colours}),
            item("grp-fold", &id, if g.folded { "Expand group" } else { "Collapse group" }, ""),
            sep(),
            item("grp-ungroup", &id, "Ungroup tabs", ""),
            item_x("grp-delete", &id, &delete, "", true, false),
        ];
        let e = self.edge();
        self.show_menu(items, e + x, e + y);
    }

    pub(crate) fn group_action(&mut self, act: &str, arg: &str) {
        let (first, rest) = arg.split_once(':').unwrap_or((arg, ""));
        let id = first.parse::<u32>().unwrap_or(0);
        match act {
            "grp-new" => self.new_group(id),
            "grp-add" => self.set_group(id, rest.parse().unwrap_or(0)),
            "grp-leave" => self.set_group(id, 0),
            "grp-tab" => self.new_tab_in_group(id),
            "grp-rename" => self.name_group(id),
            "grp-color" => {
                if let Some(g) = self.groups.iter_mut().find(|g| g.id == id) {
                    g.color = color(rest);
                }
                self.push_state();
            }
            "grp-fold" => self.fold_group(id),
            "grp-ungroup" => self.ungroup(id),
            "grp-delete" => self.delete_group(id),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_groups_tabs_are_kept_side_by_side() {
        // Already together: nothing moves.
        assert_eq!(gathered(&[0, 1, 1, 0, 2]), vec![0, 1, 2, 3, 4]);
        // A tab that left the middle of a group goes after it, and a stray member comes back.
        assert_eq!(gathered(&[1, 0, 1, 2, 1]), vec![0, 2, 4, 1, 3]);
        assert_eq!(gathered(&[]), Vec::<usize>::new());
    }

    #[test]
    fn only_our_colours_are_used() {
        assert_eq!(color("teal"), "teal");
        assert_eq!(color("url(x)"), "blue");
        assert_eq!(swatch("nonsense"), ("Blue", "#3b82f6"));
    }
}
