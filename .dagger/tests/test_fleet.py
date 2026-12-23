from __future__ import annotations

from ci.fleet import repository_expectations


def test_should_enforce_exact_consumer_set_when_central_is_not_main() -> None:
    # Given a pull-request shadow where central main still has legacy protection
    include_central = False

    # When the immutable fleet expectations are selected
    expectations = repository_expectations(include_central)

    # Then exactly the ten migrated consumers have their reviewed checks
    assert tuple(item.name for item in expectations) == (
        "agentic-context-service",
        "agentic-saga",
        "agentic-tab-context",
        "almamesh",
        "aml-filter",
        "assay",
        "edge-proc",
        "edge-reco",
        "edgeproc-core",
        "privacy-core",
    )
    contexts = {item.name: item.required_contexts for item in expectations}
    assert contexts["agentic-context-service"] == (
        "Dagger",
        "Security evidence",
        "Showcase UI",
    )
    assert contexts["aml-filter"] == ("Dagger", "Dev-tool audit")
    assert all(
        contexts[name] == ("Dagger",)
        for name in contexts
        if name not in {"agentic-context-service", "aml-filter"}
    )
    assert all(item.conversation_resolution for item in expectations)


def test_should_include_central_only_after_main_cutover() -> None:
    # Given an exact-main fleet run after central protection cutover
    include_central = True

    # When the final expectation set is selected
    expectations = repository_expectations(include_central)

    # Then ci joins with its reviewed host-engine tier as a second required context
    assert tuple(item.name for item in expectations)[-1] == "ci"
    assert expectations[-1].required_contexts == ("Dagger", "Dagger host engine")
    assert expectations[-1].linear_history is False
    assert expectations[-1].conversation_resolution is False


def test_should_expect_reviewed_extra_contexts_only_for_named_repositories() -> None:
    # Given named repositories intentionally protect additional GitHub Actions checks
    expectations = repository_expectations(include_central=True)

    # When the reviewed fleet contract is selected
    contexts = {item.name: item.required_contexts for item in expectations}

    # Then each named repository keeps its reviewed checks and the rest stay sole-Dagger
    assert contexts["agentic-context-service"] == (
        "Dagger",
        "Security evidence",
        "Showcase UI",
    )
    assert contexts["aml-filter"] == ("Dagger", "Dev-tool audit")
    assert contexts["ci"] == ("Dagger", "Dagger host engine")
    assert all(
        required == ("Dagger",)
        for name, required in contexts.items()
        if name not in {"agentic-context-service", "aml-filter", "ci"}
    )
