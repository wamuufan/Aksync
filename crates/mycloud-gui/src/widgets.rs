//! Ready components in the desktop's look. Use these before writing markup by hand.
//!
//! Every text comes from the caller, translated. Plain controls need no component: `button` (also with the classes
//! `primary`, `danger`, `flat`), `input`, `textarea`, `progress` and `code` are styled by `theme.css`. Lists are
//! made from the classes `list`, `list-row` and `list-text` in `widgets.css`.

use leptos::*;

use crate::icons::Icon;

/// A titled block of rows, the building block of settings and detail pages.
#[component]
pub fn Group(
    #[prop(into)] title: TextProp,
    #[prop(into, optional)] description: Option<TextProp>,
    children: Children,
) -> impl IntoView {
    view! {
        <section class="group">
            <h2>{move || title.get()}</h2>
            {description.map(|text| view! { <p>{move || text.get()}</p> })}
            <div class="rows">{children()}</div>
        </section>
    }
}

/// A label with any content at the end of the line.
#[component]
pub fn Row(
    #[prop(into)] label: TextProp,
    #[prop(into, optional)] hint: Option<TextProp>,
    children: Children,
) -> impl IntoView {
    view! {
        <div class="row">
            <RowLabel label hint/>
            {children()}
        </div>
    }
}

/// Buttons at the end of a group.
#[component]
pub fn ActionRow(children: Children) -> impl IntoView {
    view! { <div class="row actions">{children()}</div> }
}

#[component]
fn RowLabel(label: TextProp, hint: Option<TextProp>) -> impl IntoView {
    view! {
        <span class="row-label">
            <span>{move || label.get()}</span>
            {hint.map(|text| view! { <small>{move || text.get()}</small> })}
        </span>
    }
}

/// On or off, effective at once. The whole row reacts to a click.
#[component]
pub fn SwitchRow(
    #[prop(into)] label: TextProp,
    #[prop(into, optional)] hint: Option<TextProp>,
    #[prop(into)] checked: MaybeSignal<bool>,
    #[prop(into)] on_change: Callback<bool>,
    #[prop(into, optional)] disabled: MaybeSignal<bool>,
) -> impl IntoView {
    view! {
        <label class="row">
            <RowLabel label hint/>
            <input
                type="checkbox"
                role="switch"
                prop:checked=move || checked.get()
                disabled=move || disabled.get()
                on:change=move |event| on_change.call(event_target_checked(&event))
            />
        </label>
    }
}

/// A whole number that the user types in. `placeholder` shows what applies while it is empty.
#[component]
pub fn NumberRow(
    #[prop(into)] label: TextProp,
    #[prop(into, optional)] hint: Option<TextProp>,
    max: u64,
    #[prop(into)] value: Signal<String>,
    #[prop(into)] on_input: Callback<String>,
    #[prop(into, optional)] placeholder: Option<TextProp>,
    #[prop(into, optional)] disabled: MaybeSignal<bool>,
) -> impl IntoView {
    view! {
        <label class="row">
            <RowLabel label hint/>
            <input
                type="number"
                min="0"
                max=max.to_string()
                placeholder=placeholder.map(|text| move || text.get())
                disabled=move || disabled.get()
                prop:value=move || value.get()
                on:input=move |event| on_input.call(event_target_value(&event))
            />
        </label>
    }
}

/// A line of text that the user types in
#[component]
pub fn TextRow(
    #[prop(into)] label: TextProp,
    #[prop(into, optional)] hint: Option<TextProp>,
    #[prop(into)] value: Signal<String>,
    #[prop(into)] on_input: Callback<String>,
    placeholder: &'static str,
) -> impl IntoView {
    view! {
        <label class="row">
            <RowLabel label hint/>
            <input
                type="text"
                placeholder=placeholder
                prop:value=move || value.get()
                on:input=move |event| on_input.call(event_target_value(&event))
            />
        </label>
    }
}

/// One of a few fixed choices. `options` holds the value and its visible name.
#[component]
pub fn Select<T>(
    options: Vec<(T, TextProp)>,
    #[prop(into)] selected: Signal<T>,
    #[prop(into)] on_change: Callback<T>,
    #[prop(into, optional)] label: Option<TextProp>,
    #[prop(into, optional)] disabled: MaybeSignal<bool>,
) -> impl IntoView
where
    T: Copy + PartialEq + 'static,
{
    let values = options.iter().map(|(value, _)| *value).collect::<Vec<_>>();
    let options = options
        .into_iter()
        .map(|(value, name)| {
            view! {
                <option prop:selected=move || selected.get() == value>{move || name.get()}</option>
            }
        })
        .collect_view();
    let element = create_node_ref::<html::Select>();
    let report = move |_| {
        let index = element
            .get_untracked()
            .and_then(|select| usize::try_from(select.selected_index()).ok());
        if let Some(value) = index.and_then(|index| values.get(index)) {
            on_change.call(*value);
        }
    };
    view! {
        <select
            node_ref=element
            aria-label=label.map(|text| move || text.get())
            disabled=move || disabled.get()
            on:change=report
        >
            {options}
        </select>
    }
}

#[component]
pub fn SelectRow<T>(
    #[prop(into)] label: TextProp,
    #[prop(into, optional)] hint: Option<TextProp>,
    options: Vec<(T, TextProp)>,
    #[prop(into)] selected: Signal<T>,
    #[prop(into)] on_change: Callback<T>,
) -> impl IntoView
where
    T: Copy + PartialEq + 'static,
{
    view! {
        <label class="row">
            <RowLabel label hint/>
            <Select options selected on_change/>
        </label>
    }
}

/// A label above a control, for forms.
#[component]
pub fn Field(#[prop(into)] label: TextProp, children: Children) -> impl IntoView {
    view! {
        <label class="field">
            <span>{move || label.get()}</span>
            {children()}
        </label>
    }
}

/// The list of pages at the side of the window. Holds [`NavItem`]s.
#[component]
pub fn Sidebar(#[prop(into)] label: TextProp, children: Children) -> impl IntoView {
    view! {
        <nav class="sidebar" aria-label=move || label.get()>
            {children()}
        </nav>
    }
}

#[component]
pub fn NavItem(
    #[prop(into)] label: TextProp,
    icon: Icon,
    #[prop(into)] active: Signal<bool>,
    #[prop(into)] on_select: Callback<()>,
) -> impl IntoView {
    view! {
        <button
            class="nav-item flat"
            aria-current=move || active.get().then_some("page")
            on:click=move |_| on_select.call(())
        >
            {icon}
            <span>{move || label.get()}</span>
        </button>
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    Info,
    Positive,
    Warning,
    Negative,
}

/// A message inside the page. Put a button into `children` when the user can do something about it.
#[component]
pub fn Notice(
    kind: NoticeKind,
    #[prop(into)] text: TextProp,
    #[prop(optional)] children: Option<Children>,
) -> impl IntoView {
    let class = match kind {
        NoticeKind::Info => "notice",
        NoticeKind::Positive => "notice positive",
        NoticeKind::Warning => "notice warning",
        NoticeKind::Negative => "notice negative",
    };
    // Only problems interrupt what a screen reader is saying
    let role = match kind {
        NoticeKind::Info | NoticeKind::Positive => "status",
        NoticeKind::Warning | NoticeKind::Negative => "alert",
    };
    view! {
        <div class=class role=role>
            <div>{move || text.get()}</div>
            {children.map(|children| children())}
        </div>
    }
}

/// The result of the last action: whether it failed, and what to tell the user
pub type Outcome = Option<(bool, String)>;

/// Shows the result of an action until the next one.
#[component]
pub fn OutcomeNotice(#[prop(into)] outcome: Signal<Outcome>) -> impl IntoView {
    move || {
        outcome.get().map(|(is_error, text)| {
            let kind = if is_error {
                NoticeKind::Negative
            } else {
                NoticeKind::Positive
            };
            view! { <Notice kind text/> }
        })
    }
}

/// What a list or page shows while it has nothing to show.
#[component]
pub fn EmptyState(#[prop(into)] title: TextProp) -> impl IntoView {
    view! { <div class="empty"><p>{move || title.get()}</p></div> }
}

/// Work without a known end. For a known end use `<progress>`.
#[component]
pub fn Spinner() -> impl IntoView {
    view! { <span class="spinner" aria-hidden="true"></span> }
}

/// Icon and text of a button. While `busy`, a spinner takes the place of the icon.
#[component]
pub fn ButtonLabel(
    icon: Icon,
    #[prop(into)] text: TextProp,
    #[prop(into, optional)] busy: MaybeSignal<bool>,
) -> impl IntoView {
    view! {
        {move || if busy.get() { view! { <Spinner/> }.into_view() } else { icon.into_view() }}
        <span>{move || text.get()}</span>
    }
}

/// A part of the page that opens below its title. The caller keeps whether it is open.
#[component]
pub fn Disclosure(
    #[prop(into)] title: TextProp,
    #[prop(into)] open: Signal<bool>,
    #[prop(into)] on_toggle: Callback<()>,
    children: Children,
) -> impl IntoView {
    view! {
        <div class="disclosure">
            <button
                type="button"
                class="flat"
                aria-expanded=move || open.get().to_string()
                on:click=move |_| on_toggle.call(())
            >
                {Icon::ChevronRight}
                <span>{move || title.get()}</span>
            </button>
            <div class="disclosure-body" hidden=move || !open.get()>{children()}</div>
        </div>
    }
}

/// A window above the page. It opens and closes with `open`; Escape does nothing unless `on_escape` is set.
#[component]
pub fn Dialog(
    #[prop(into)] open: Signal<bool>,
    #[prop(into)] title: TextProp,
    #[prop(into, optional)] on_escape: Option<Callback<()>>,
    children: Children,
) -> impl IntoView {
    let element = create_node_ref::<html::Dialog>();
    create_effect(move |_| {
        let Some(dialog) = element.get() else { return };
        if !open.get() {
            dialog.close();
        } else if !dialog.open() && dialog.show_modal().is_err() {
            logging::error!("The dialog could not be opened");
        }
    });
    let on_cancel = move |event: ev::Event| {
        // The dialog itself closes only when `open` says so
        event.prevent_default();
        if let Some(on_escape) = on_escape {
            on_escape.call(());
        }
    };
    view! {
        <dialog
            node_ref=element
            class="confirm"
            aria-label={
                let title = title.clone();
                move || title.get()
            }
            on:cancel=on_cancel
        >
            <h2>{move || title.get()}</h2>
            {children()}
        </dialog>
    }
}

/// Asks before something that cannot be undone. Name the action on the button ("Delete"), not "OK".
/// Escape and the cancel button close it without an effect.
#[component]
pub fn ConfirmDialog(
    open: RwSignal<bool>,
    #[prop(into)] title: TextProp,
    #[prop(into)] text: TextProp,
    #[prop(into)] confirm: TextProp,
    #[prop(into)] cancel: TextProp,
    #[prop(into)] on_confirm: Callback<()>,
) -> impl IntoView {
    view! {
        <Dialog open title on_escape=move |()| open.set(false)>
            <p>{move || text.get()}</p>
            <footer>
                // First in line, so that Enter does not destroy anything by accident
                <button on:click=move |_| open.set(false)>{move || cancel.get()}</button>
                <button
                    class="danger"
                    on:click=move |_| {
                        open.set(false);
                        on_confirm.call(());
                    }
                >
                    {move || confirm.get()}
                </button>
            </footer>
        </Dialog>
    }
}
