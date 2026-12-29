//! Shows every component on one page, for looking at them and for `check_theme.py`. Only in debug builds, at
//! `#gallery`. A developer tool: its texts are not translated.

use leptos::*;

use crate::icons::Icon;
use crate::widgets::{
    ActionRow, ButtonLabel, ConfirmDialog, Disclosure, EmptyState, Field, Group, NavItem, Notice,
    NoticeKind, NumberRow, Row, SelectRow, Sidebar, SwitchRow,
};

pub fn is_requested() -> bool {
    window()
        .location()
        .hash()
        .is_ok_and(|hash| hash == "#gallery")
}

#[component]
pub fn Gallery() -> impl IntoView {
    let is_on = create_rw_signal(true);
    let is_open = create_rw_signal(true);
    let is_dialog_open = create_rw_signal(false);
    let choice = create_rw_signal(1);
    let number = create_rw_signal("30".to_string());
    let page = create_rw_signal(0);
    let pages = ["Overview", "Devices", "Settings"];
    view! {
        <div class="workspace">
            <aside>
                <Sidebar label="Pages">
                    {pages
                        .into_iter()
                        .enumerate()
                        .map(|(index, name)| view! {
                            <NavItem
                                label=name
                                icon=Icon::Folder
                                active=Signal::derive(move || page.get() == index)
                                on_select=move |()| page.set(index)
                            />
                        })
                        .collect_view()}
                </Sidebar>
            </aside>
            <main>
                <Group title="Group" description="Description of the group">
                    <SwitchRow label="Switch" hint="With a hint" checked=is_on on_change=move |on| is_on.set(on)/>
                    <SwitchRow label="Disabled switch" checked=false on_change=|_| () disabled=true/>
                    <SelectRow
                        label="Select"
                        options=vec![(0, "First".into()), (1, "Second".into())]
                        selected=choice
                        on_change=move |value| choice.set(value)
                    />
                    <NumberRow label="Number" max=100 value=number on_input=move |text| number.set(text)/>
                    <Row label="Badges">
                        <span class="badge">"Plain"</span>
                        <span class="badge positive">"Positive"</span>
                        <span class="badge warning">"Warning"</span>
                        <span class="badge negative">"Negative"</span>
                        <span class="badge accent">"Accent"</span>
                    </Row>
                    <Row label="Work"><progress value="0.6"></progress></Row>
                    <ActionRow>
                        <button><ButtonLabel icon=Icon::Sync text="Normal"/></button>
                        <button class="primary"><ButtonLabel icon=Icon::Save text="Primary" busy=true/></button>
                        <button class="danger" on:click=move |_| is_dialog_open.set(true)>"Delete"</button>
                    </ActionRow>
                </Group>
                <Field label="Field"><input placeholder="Placeholder"/></Field>
                <Disclosure title="Disclosure" open=is_open on_toggle=move |()| is_open.update(|open| *open = !*open)>
                    <p>"Text with " <a href="#gallery">"a link"</a> " and " <code>"monospace"</code></p>
                </Disclosure>
                <div class="list">
                    <div class="list-row">
                        {Icon::Document}
                        <div class="list-text"><strong>"List row"</strong><small>"Second line"</small></div>
                        <small>"End"</small>
                    </div>
                    <EmptyState title="Nothing here"/>
                </div>
                <Notice kind=NoticeKind::Info text="Information"/>
                <Notice kind=NoticeKind::Positive text="Success"/>
                <Notice kind=NoticeKind::Warning text="Warning"/>
                <Notice kind=NoticeKind::Negative text="Error"><button>"Retry"</button></Notice>
            </main>
            <ConfirmDialog
                open=is_dialog_open
                title="Delete the file?"
                text="It cannot be restored."
                confirm="Delete"
                cancel="Cancel"
                on_confirm=|()| ()
            />
        </div>
    }
}
