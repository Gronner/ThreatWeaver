"""Type stubs for the native module `threatweaver._core`."""

def version() -> str:
    """The version of the native core, which is the one of the package."""

def analyze(ir: str, /) -> Analysis:
    """Validate the IR (a JSON document), evaluate the rules, merge the assessment.

    Raises `ValidationError` if the IR is invalid.
    """

class Analysis:
    """Opaque handle to the result of an analysis. It lives in the core."""

    def threats_json(self) -> str:
        """The threats as JSON, sorted by element ID and rule ID."""

    def eliminated_json(self) -> str:
        """The eliminated threats as JSON, sorted like threats."""

    def orphans_json(self) -> str:
        """The orphaned entries as JSON, sorted like threats."""

    def assumptions_json(self) -> str:
        """The assumptions as JSON, sorted by ID, with the threats relying on them."""

    def lints_json(self) -> str:
        """The lint findings as JSON, sorted by lint ID and the IDs they name."""

    def report(
        self,
        *,
        template: str | None,
        fonts: list[str],
        creation_date: tuple[int, int, int],
        language: str,
        pdf_ua: bool,
        diagram_risk_colors: bool,
    ) -> bytes:
        """The PDF report.

        `template` is a directory with a `main.typ`, `fonts` are font files or
        directories, `creation_date` is year, month and day. The default
        template and the bundled fonts are used if none are given.
        `diagram_risk_colors` is passed on to the template. Raises
        `ReportError` with every problem.
        """

class ValidationError(Exception):
    """The IR is invalid. `args[0]` is the list of problems."""

    args: tuple[list[str]]

class ReportError(Exception):
    """The report couldn't be generated. `args[0]` is the list of problems."""

    args: tuple[list[str]]
