import inspect

from hypothesis import given, strategies as st

import agentwall.labels as labels_mod
from agentwall.labels import Label, Level, leq, new_session_id

levels = st.sampled_from(list(Level))
provs = st.frozensets(st.sampled_from(["a", "b", "c", "tool:x", "file:y"]), max_size=3)
sessions = st.one_of(st.none(), st.sampled_from(["20260101T000000.000001-aa", "20260102T000000.000001-bb",
                                                 "20260103T000000.000001-cc"]))
label_st = st.builds(Label, levels, provs, sessions)


@given(label_st, label_st)
def test_join_commutative(a, b):
    assert a.join(b) == b.join(a)


@given(label_st, label_st, label_st)
def test_join_associative(a, b, c):
    assert a.join(b).join(c) == a.join(b.join(c))


@given(label_st)
def test_join_idempotent(a):
    assert a.join(a) == a


@given(label_st, label_st)
def test_join_is_upper_bound_and_never_lowers(a, b):
    j = a.join(b)
    assert leq(a.level, j.level) and leq(b.level, j.level)
    assert a.prov <= j.prov and b.prov <= j.prov


@given(label_st, label_st)
def test_join_keeps_earliest_session(a, b):
    ss = [s for s in (a.session, b.session) if s is not None]
    assert a.join(b).session == (min(ss) if ss else None)


def test_leq_order():
    assert leq(Level.T, Level.U) and leq(Level.U, Level.E) and not leq(Level.E, Level.U)


def test_labels_immutable():
    lab = Label(Level.E)
    try:
        lab.level = Level.T  # type: ignore[misc]
    except Exception:
        return
    raise AssertionError("Label must be frozen")


def test_no_lowering_api_in_labels_module():
    """Only `agentwall.store.endorse` may lower a label; the lattice module offers join only."""
    names = {n for n, _ in inspect.getmembers(Label)} | set(dir(labels_mod))
    for bad in ("meet", "lower", "declassify", "endorse", "downgrade"):
        assert not any(bad in n.lower() for n in names), bad


def test_session_ids_sort_in_creation_order():
    ids = [new_session_id() for _ in range(50)]
    assert ids == sorted(ids) and len(set(ids)) == 50
