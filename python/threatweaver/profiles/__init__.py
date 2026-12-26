"""Profiles: rules and defaults for a standard or a method."""

from __future__ import annotations

import os
from collections import Counter
from collections.abc import Sequence
from enum import Enum
from pathlib import Path
from typing import Any, Final, Generic, cast, overload

from threatweaver._fields import StrPath, as_items, id_text, shown, wrong_item
from threatweaver.errors import ModelError
from threatweaver.lints import LintConfig, lints_problem
from threatweaver.rating import RatingScheme, RatingT, SchemeRatingT, SimpleRating
from threatweaver.rating import simple as simple_scheme
from threatweaver.rules import Rule

__all__ = ["KEEP", "Keep", "Profile"]


class Keep(Enum):
    """The type of `KEEP`."""

    KEEP = "keep"


KEEP: Final = Keep.KEEP
"""Keeps the rating scheme or the template of the profile in `Profile.derive`."""


def _as_rule(item: object) -> Rule[Any] | None:
    """The item if it is a rule. Items come from the user, so they may be anything."""
    return cast("Rule[Any]", item) if isinstance(item, Rule) else None


def _rule_id(rule: Rule[Any]) -> str:
    """The ID as a string (one that isn't is for lowering to report)."""
    return id_text(rule.id)


def _as_scheme(item: object) -> RatingScheme[Any, Any] | None:
    """The item if it is a rating scheme (a wrong one is for lowering to report)."""
    if isinstance(item, RatingScheme):
        return cast("RatingScheme[Any, Any]", item)
    return None


def _fspath(template: object) -> str | None:
    """The file system path of a `str` or path-like object, else `None`.

    An empty path is none: it would be the working directory.
    """
    if not isinstance(template, (str, os.PathLike)):
        return None
    path = cast("object", os.fspath(cast("os.PathLike[str]", template)))
    return path if isinstance(path, str) and path != "" else None


def _template_path(
    profile_id: str, template: object, problems: list[str]
) -> Path | None:
    """The template as a `Path`, or `None` (a problem is added if it isn't one)."""
    if template is None:
        return None
    path = _fspath(template)
    if path is not None:
        return Path(path)
    problems.append(
        f"profile '{id_text(profile_id)}': the template {shown(template)} is not a path"
    )
    return None


class Profile(Generic[RatingT]):
    """A set of rules with a rating scheme, levels for lints and a report template.

    Pass it to the model: `Model(profile=...)`. `derive` makes a new profile from an
    existing one. The type parameter `RatingT` is the rating class of the scheme.

    Raises `ModelError` if `template` isn't a path.
    """

    id: str
    """The ID: any text."""
    rating_scheme: RatingScheme[RatingT, Any]
    """The scheme of the ratings. It is the simple scheme by default
    (`threatweaver.rating.simple`)."""
    lints: LintConfig
    """The levels of lints that the profile sets."""
    template: Path | None
    """The directory of the report template, or `None`.

    `Analysis.report` uses it if it is given no template of its own. A relative path is
    relative to the working directory at that time. So a package with a profile passes
    `Path(__file__).parent / "template"`.
    """

    @overload
    def __init__(
        self: Profile[SimpleRating],
        id: str,
        *,
        rules: Sequence[Rule[Any]] = (),
        rating_scheme: None = None,
        lints: LintConfig | None = None,
        template: StrPath | None = None,
    ) -> None: ...
    @overload
    def __init__(
        self: Profile[SchemeRatingT],
        id: str,
        *,
        rules: Sequence[Rule[Any]] = (),
        rating_scheme: RatingScheme[SchemeRatingT, Any],
        lints: LintConfig | None = None,
        template: StrPath | None = None,
    ) -> None: ...
    def __init__(
        self,
        id: str,
        *,
        rules: Sequence[Rule[Any]] = (),
        rating_scheme: RatingScheme[Any, Any] | None = None,
        lints: LintConfig | None = None,
        template: StrPath | None = None,
    ) -> None:
        self.id = id
        self._rules: tuple[Rule[Any], ...] = tuple(as_items(rules))
        scheme: RatingScheme[Any, Any] = (
            simple_scheme if rating_scheme is None else rating_scheme
        )
        self.rating_scheme = scheme
        self.lints = LintConfig() if lints is None else lints
        problems: list[str] = []
        self.template = _template_path(id, template, problems)
        if problems:
            raise ModelError(problems)

    @property
    def rules(self) -> tuple[Rule[Any], ...]:
        """The rules in the order in which they were given.

        They can't be changed. `derive` makes a profile with other rules.
        """
        return self._rules

    @overload
    def derive(
        self,
        id: str,
        *,
        add: Sequence[Rule[Any]] = (),
        replace: Sequence[Rule[Any]] = (),
        remove: Sequence[Rule[Any] | str] = (),
        rating_scheme: Keep = KEEP,
        lints: LintConfig | None = None,
        template: StrPath | Keep | None = KEEP,
    ) -> Profile[RatingT]: ...
    @overload
    def derive(
        self,
        id: str,
        *,
        add: Sequence[Rule[Any]] = (),
        replace: Sequence[Rule[Any]] = (),
        remove: Sequence[Rule[Any] | str] = (),
        rating_scheme: None,
        lints: LintConfig | None = None,
        template: StrPath | Keep | None = KEEP,
    ) -> Profile[SimpleRating]: ...
    @overload
    def derive(
        self,
        id: str,
        *,
        add: Sequence[Rule[Any]] = (),
        replace: Sequence[Rule[Any]] = (),
        remove: Sequence[Rule[Any] | str] = (),
        rating_scheme: RatingScheme[SchemeRatingT, Any],
        lints: LintConfig | None = None,
        template: StrPath | Keep | None = KEEP,
    ) -> Profile[SchemeRatingT]: ...
    def derive(
        self,
        id: str,
        *,
        add: Sequence[Rule[Any]] = (),
        replace: Sequence[Rule[Any]] = (),
        remove: Sequence[Rule[Any] | str] = (),
        rating_scheme: RatingScheme[Any, Any] | Keep | None = KEEP,
        lints: LintConfig | None = None,
        template: StrPath | Keep | None = KEEP,
    ) -> Profile[Any]:
        """Make a new profile from this one, which stays as it is.

        - `add`: rules with an ID that this profile doesn't have.
        - `replace`: rules with the ID of a rule of this profile. Each takes the
          place of the old one.
        - `remove`: rules of this profile, or their IDs.
        - `rating_scheme`: another scheme. `None` is the simple one.
        - `lints`: levels that are set in addition to those of this profile.
        - `template`: another directory. `None` is the default template.

        >>> from threatweaver.profiles import generic
        >>> shop = generic.profile.derive(
        ...     "shop", remove=[generic.repudiation_data_store]
        ... )
        >>> len(generic.profile.rules), len(shop.rules)
        (15, 14)

        If the new scheme has another scale for the level, the new profile doesn't get
        the threshold `LintConfig.untreated_risk_above` of this one, and
        `Lint.UNTREATED_RISK_ABOVE` has its default level again. Set both in `lints`
        for the new scale.

        Raises `ModelError` with all problems, e.g. for an ID that this profile has
        already in `add`, an unknown one in `replace` or `remove`, or one that is
        given twice.
        """
        problems: list[str] = []
        own: dict[str, Rule[Any]] = {}
        # A wrong item is for lowering to report.
        own_rules: tuple[Any, ...] = self.rules
        for item in own_rules:
            if (rule := _as_rule(item)) is not None:
                # The first of two rules with one ID counts. The parent is wrong
                # then, and lowering reports the duplicate.
                own.setdefault(_rule_id(rule), rule)
        named: list[str] = []
        removed: set[str] = set()
        replacements: dict[str, Rule[Any]] = {}
        added: list[Rule[Any]] = []
        where = f"profile '{id_text(id)}'"
        missing = f"the profile '{id_text(self.id)}' has no rule"

        for item in cast("list[Any]", as_items(remove)):
            rule = _as_rule(item)
            if isinstance(item, str):
                rule_id = item
            elif rule is not None:
                rule_id = _rule_id(rule)
            else:
                problem = wrong_item(item, "a rule or a rule ID", "rules or rule IDs")
                problems.append(f"{where}: remove: {problem}")
                continue
            named.append(rule_id)
            if rule_id not in own:
                problems.append(f"{where}: remove: {missing} '{rule_id}'")
            elif rule is not None and own[rule_id] is not rule:
                problems.append(
                    f"{where}: remove: the rule '{rule_id}' is not the rule of that"
                    f" ID in the profile '{id_text(self.id)}'"
                )
            else:
                removed.add(rule_id)
        for item in cast("list[Any]", as_items(replace)):
            if (rule := _as_rule(item)) is None:
                problems.append(f"{where}: replace: {wrong_item(item, 'a rule')}")
                continue
            rule_id = _rule_id(rule)
            named.append(rule_id)
            if rule_id not in own:
                problems.append(f"{where}: replace: {missing} '{rule_id}'")
            else:
                replacements[rule_id] = rule
        for item in cast("list[Any]", as_items(add)):
            if (rule := _as_rule(item)) is None:
                problems.append(f"{where}: add: {wrong_item(item, 'a rule')}")
                continue
            rule_id = _rule_id(rule)
            named.append(rule_id)
            if rule_id in own:
                problems.append(
                    f"{where}: add: the profile '{id_text(self.id)}' already has a rule"
                    f" '{rule_id}', use replace"
                )
            else:
                added.append(rule)
        problems.extend(
            f"{where}: the rule ID '{rule_id}' is given twice"
            for rule_id, count in Counter(named).items()
            if count > 1
        )
        for owner, config in ((self.id, self.lints), (id, lints)):
            problem = None if config is None else lints_problem(config)
            if problem is not None:
                problems.append(f"profile '{id_text(owner)}': {problem}")
        new_template = (
            self.template
            if isinstance(template, Keep)
            else _template_path(id, template, problems)
        )
        if problems:
            # A wrong item that is repeated is reported once.
            raise ModelError(list(dict.fromkeys(problems)))

        rules: list[Any] = []
        for item in own_rules:
            own_rule = _as_rule(item)
            if own_rule is None:
                rules.append(item)  # lowering reports it
            elif _rule_id(own_rule) not in removed:
                rules.append(replacements.get(_rule_id(own_rule), own_rule))
        rules.extend(added)

        base = self.lints
        scheme: RatingScheme[Any, Any]
        if isinstance(rating_scheme, Keep):
            scheme = self.rating_scheme
        else:
            scheme = simple_scheme if rating_scheme is None else rating_scheme
            if _as_scheme(scheme) is not None:  # else lowering reports it
                base = base.on_scale(scheme.levels)
        return Profile(
            id,
            rules=rules,
            rating_scheme=scheme,
            lints=base if lints is None else lints.over(base),
            template=new_template,
        )
