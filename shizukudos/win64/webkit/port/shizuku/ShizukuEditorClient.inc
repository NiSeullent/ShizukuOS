/*
 * SPDX-License-Identifier: BSD-2-Clause
 * The method list follows WebCore's EmptyEditorClient (loader/EmptyClients.cpp, Copyright (C) Apple Inc. and others,
 * BSD-2-Clause, at the pinned WebKit commit). Changes for the ShizukuOS port: editing is allowed, undo/redo is kept,
 * and keyboard events run editor commands.
 *
 * Included only by ShizukuBrowser.cpp, inside namespace Shizuku.
 */
class TextCheckerShizuku final : public WebCore::TextCheckerClient {
    bool shouldEraseMarkersAfterChangeSelection(TextCheckingType) const final { return true; }
    void ignoreWordInSpellDocument(const String&) final { }
    void learnWord(const String&) final { }
    void checkSpellingOfString(StringView, int*, int*) final { }
    void checkGrammarOfString(StringView, Vector<GrammarDetail>&, int*, int*) final { }
    void getGuessesForWord(const String&, const String&, const VisibleSelection&, Vector<String>&) final { }
    void requestCheckingOfString(TextCheckingRequest& request, const VisibleSelection&) final { request.didCancel(); }
    void requestExtendedCheckingOfString(TextCheckingRequest& request, const VisibleSelection&) final { request.didCancel(); }
};

class EditorClientShizuku final : public WebCore::EditorClient {
    WTF_DEPRECATED_MAKE_FAST_ALLOCATED(EditorClientShizuku);
    WTF_OVERRIDE_DELETE_FOR_CHECKED_PTR(EditorClientShizuku);
public:
    explicit EditorClientShizuku(BrowserPage& page)
        : m_page(page)
    {
    }

private:
    bool shouldDeleteRange(const std::optional<SimpleRange>&) final { return true; }
    bool smartInsertDeleteEnabled() final { return false; }
    bool isSelectTrailingWhitespaceEnabled() const final { return false; }
    bool isContinuousSpellCheckingEnabled() final { return false; }
    void toggleContinuousSpellChecking() final { }
    bool isGrammarCheckingEnabled() final { return false; }
    void toggleGrammarChecking() final { }
    int spellCheckerDocumentTag() final { return -1; }

    bool shouldBeginEditing(const SimpleRange&) final { return true; }
    bool shouldEndEditing(const SimpleRange&) final { return true; }
    bool shouldInsertNode(Node&, const std::optional<SimpleRange>&, EditorInsertAction) final { return true; }
    bool shouldInsertText(const String&, const std::optional<SimpleRange>&, EditorInsertAction) final { return true; }
    bool shouldChangeSelectedRange(const std::optional<SimpleRange>&, const std::optional<SimpleRange>&, Affinity, bool) final { return true; }

    bool shouldApplyStyle(const StyleProperties&, const std::optional<SimpleRange>&) final { return true; }
    void didApplyStyle() final { }
    bool shouldMoveRangeAfterDelete(const SimpleRange&, const SimpleRange&) final { return true; }

    void didBeginEditing() final { }
    void respondToChangedContents() final { }
    void respondToChangedSelection(LocalFrame*) final { }
    void updateEditorStateAfterLayoutIfEditabilityChanged() final { }
    void discardedComposition(const Document&) final { }
    void canceledComposition() final { }
    void didUpdateComposition() final { }
    void didEndEditing() final { }
    void didEndUserTriggeredSelectionChanges() final { }
    void willWriteSelectionToPasteboard(const std::optional<SimpleRange>&) final { }
    void didWriteSelectionToPasteboard() final { }
    void getClientPasteboardData(const std::optional<SimpleRange>&, Vector<std::pair<String, RefPtr<SharedBuffer>>>&) final { }
    void requestCandidatesForSelection(const VisibleSelection&) final { }
    void handleAcceptedCandidateWithSoftSpaces(const TextCheckingResult&) final { }

    void registerUndoStep(UndoStep& step) final
    {
        m_undo.append(step);
        if (m_undo.size() > 200)
            m_undo.removeFirst();
        if (!m_redoing)
            m_redo.clear();
    }
    void registerRedoStep(UndoStep& step) final { m_redo.append(step); }
    void clearUndoRedoOperations() final { m_undo.clear(); m_redo.clear(); }

    DOMPasteAccessResponse requestDOMPasteAccess(DOMPasteAccessCategory, FrameIdentifier, const String&) final { return DOMPasteAccessResponse::DeniedForGesture; }

    bool canCopyCut(LocalFrame*, bool defaultValue) const final { return defaultValue; }
    bool canPaste(LocalFrame*, bool defaultValue) const final { return defaultValue; }
    bool canUndo() const final { return !m_undo.isEmpty(); }
    bool canRedo() const final { return !m_redo.isEmpty(); }

    void undo() final
    {
        if (m_undo.isEmpty())
            return;
        Ref step = m_undo.takeLast();
        step->unapply();
    }
    void redo() final
    {
        if (m_redo.isEmpty())
            return;
        Ref step = m_redo.takeLast();
        m_redoing = true;
        step->reapply();
        m_redoing = false;
    }

    void handleKeyboardEvent(KeyboardEvent& event) final { handleEditingKey(m_page, event); }
    void handleInputMethodKeydown(KeyboardEvent&) final { }

    void textFieldDidBeginEditing(Element&) final { }
    void textFieldDidEndEditing(Element&) final { }
    void textDidChangeInTextField(Element&) final { }
    bool doTextFieldCommandFromEvent(Element&, KeyboardEvent*) final { return false; }
    void textWillBeDeletedInTextField(Element&) final { }
    void textDidChangeInTextArea(Element&) final { }
    void overflowScrollPositionChanged() final { }
    void subFrameScrollPositionChanged() final { }

    bool performTwoStepDrop(DocumentFragment&, const SimpleRange&, bool) final { return false; }

    void updateSpellingUIWithGrammarString(const String&, const GrammarDetail&) final { }
    void updateSpellingUIWithMisspelledWord(const String&) final { }
    void showSpellingUI(bool) final { }
    bool spellingUIIsShowing() final { return false; }

    void setInputMethodState(Element*) final { }

    TextCheckerClient* textChecker() final { return &m_textChecker; }

    BrowserPage& m_page;
    TextCheckerShizuku m_textChecker;
    Deque<Ref<UndoStep>> m_undo;
    Deque<Ref<UndoStep>> m_redo;
    bool m_redoing { false };
};
