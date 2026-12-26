# Work with a coding agent

Give the agent the system description, the installed version and the matching
[Python reference](../reference/index.md). Include the decisions your team has
already made. Leave out secrets and real pickup codes. Ask for the flows and
trust boundaries first. Review them before asking for Python.

## Instructions to copy

> List the assets, actors, stores and flows in scope. Mark who controls each
> endpoint and where trust changes. Ask me about missing facts. Leave unknown
> properties unset. Don't invent safeguards, evidence or risk ratings.
>
> Use only the documented API for my version. Preserve existing IDs. Show which
> assessments need review when you change data, endpoints, rules or controls,
> even if the threat IDs stay the same.
>
> Show me the code before running it. After approval, analyze the model and
> generate the report. List new and missing threats, undecided matches,
> eliminated threats, orphaned entries and lint findings. Don't suppress a
> check, accept a risk or mark a treatment verified on my behalf.

## Review the result

Read the Python and any Typst templates before approving execution. They are
[trusted code](repo:SECURITY.md). Compare the diagram with the actual system.
Ask the team to explain each change in risk. For a locker, a claim that TLS
prevents someone using the same code twice needs another look: the two
requests can both arrive intact.
