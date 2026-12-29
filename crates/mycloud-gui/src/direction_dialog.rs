//! Asks once about all new folders that the vault already has files of.

use std::collections::BTreeSet;

use leptos::*;

use crate::i18n::{tr, Language};
use crate::tauri_bridge::{self, DirectionAnswer, DirectionQuestion};
use crate::widgets::{Dialog, OutcomeNotice};

type FolderId = (String, String);

fn id_of(question: &DirectionQuestion) -> FolderId {
    (question.scope.clone(), question.folder.clone())
}

/// `is_allowed`: whether the page may ask now. `on_answered` is called after the daemon has taken the answers.
#[component]
pub fn DirectionDialog(
    lang: ReadSignal<Language>,
    questions: RwSignal<Vec<DirectionQuestion>>,
    #[prop(into)] is_allowed: Signal<bool>,
    on_answered: Callback<()>,
) -> impl IntoView {
    // Folders that are only uploaded. Everything else is wanted here, which is why the user is asked at all.
    let (refused, set_refused) = create_signal(BTreeSet::<FolderId>::new());
    let (is_sending, set_is_sending) = create_signal(false);
    let (error, set_error) = create_signal(None::<String>);
    let is_open = create_memo(move |_| is_allowed.get() && questions.with(|list| !list.is_empty()));

    let send = move |download_none: bool| {
        let answers: Vec<DirectionAnswer> = questions.with_untracked(|list| {
            let refused = refused.get_untracked();
            list.iter()
                .map(|question| DirectionAnswer {
                    scope: question.scope.clone(),
                    folder: question.folder.clone(),
                    download: !download_none && !refused.contains(&id_of(question)),
                })
                .collect()
        });
        set_is_sending.set(true);
        set_error.set(None);
        spawn_local(async move {
            match tauri_bridge::answer_direction_questions(answers).await {
                Ok(()) => {
                    questions.set(Vec::new());
                    set_refused.set(BTreeSet::new());
                    on_answered.call(());
                }
                Err(e) => set_error.set(Some(lang.get_untracked().translate_error(&e))),
            }
            set_is_sending.set(false);
        });
    };

    let outcome = Signal::derive(move || error.get().map(|message| (true, message)));

    view! {
        <Dialog open=is_open title=tr(lang, Language::direction_question_title)>
            <p>{tr(lang, Language::direction_question_text)}</p>
            <div class="list">
                <For
                    each=move || questions.get()
                    key=id_of
                    children=move |question| {
                        let id = id_of(&question);
                        let id_change = id.clone();
                        view! {
                            <label class="list-row">
                                <input
                                    type="checkbox"
                                    prop:checked=move || !refused.with(|r| r.contains(&id))
                                    prop:disabled=move || is_sending.get()
                                    on:change=move |ev| {
                                        let is_wanted = event_target_checked(&ev);
                                        set_refused.update(|refused| {
                                            if is_wanted {
                                                refused.remove(&id_change);
                                            } else {
                                                refused.insert(id_change.clone());
                                            }
                                        });
                                    }
                                />
                                <span>{question.folder.clone()}</span>
                            </label>
                        }
                    }
                />
            </div>
            <OutcomeNotice outcome/>
            <footer>
                <button disabled=move || is_sending.get() on:click=move |_| send(true)>
                    {tr(lang, Language::direction_question_none)}
                </button>
                <button
                    class="primary"
                    disabled=move || {
                        is_sending.get()
                            || questions.with(|q| refused.with(|r| q.iter().all(|q| r.contains(&id_of(q)))))
                    }
                    on:click=move |_| send(false)
                >
                    {tr(lang, Language::direction_question_download)}
                </button>
            </footer>
        </Dialog>
    }
}
