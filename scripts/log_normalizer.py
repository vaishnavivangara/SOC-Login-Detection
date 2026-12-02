
"""
SOC Threat Monitor - Log Normalizer

Converts authentication CSV files with different
column names into a standardized format.

Standard output columns:
- timestamp
- source_computer
- source_account
- destination_computer
- event_type
- outcome
"""

import re
import pandas as pd


REQUIRED_COLUMNS = [
    "timestamp",
    "source_computer",
    "source_account",
    "destination_computer",
    "event_type",
    "outcome",
]


# Alternative column names commonly found in CSV exports.
# These are examples, not guarantees for every log source.

COLUMN_ALIASES = {
    "timestamp": [
        "timestamp",
        "time",
        "event_time",
        "datetime",
        "date_time",
        "time_generated",
        "timecreated",
        "event_timestamp",
    ],
    "source_computer": [
        "source_computer",
        "source",
        "source_host",
        "source_hostname",
        "src_host",
        "src_ip",
        "source_ip",
        "ip_address",
        "client_ip",
        "workstation",
        "workstation_name",
    ],
    "source_account": [
        "source_account",
        "username",
        "user",
        "user_name",
        "account",
        "account_name",
        "target_username",
        "principal",
        "identity",
    ],
    "destination_computer": [
        "destination_computer",
        "destination",
        "destination_host",
        "destination_hostname",
        "dest_host",
        "dst_host",
        "server",
        "server_name",
        "target_host",
    ],
    "event_type": [
        "event_type",
        "event",
        "action",
        "activity",
        "event_id",
        "eventid",
        "event_code",
        "eventcode",
    ],
    "outcome": [
        "outcome",
        "status",
        "result",
        "login_status",
        "authentication_result",
        "auth_result",
        "success",
    ],
}


def normalize_column_name(name):
    """
    Convert a column name into a consistent format.

    Examples:
        Source IP -> source_ip
        User-Name -> user_name
        EventID   -> eventid
    """

    name = str(name).strip().lower()

    name = re.sub(
        r"[^a-z0-9]+",
        "_",
        name,
    )

    return name.strip("_")


def detect_column_mapping(columns):
    """
    Suggest mappings between uploaded CSV columns
    and the required SOC Threat Monitor columns.

    Returns:
        dict: {standard_column: original_column}

    Ambiguous columns are not mapped automatically.
    """

    original_columns = list(columns)

    mapping = {}
    used_columns = set()

    for required in REQUIRED_COLUMNS:

        aliases = set(
            COLUMN_ALIASES.get(required, [])
        )

        matches = [
            column
            for column in original_columns
            if normalize_column_name(column) in aliases
            and column not in used_columns
        ]

        # Prefer the exact standard name when available.
        exact_matches = [
            column
            for column in matches
            if column == required
        ]

        if len(exact_matches) == 1:
            selected = exact_matches[0]

        elif len(matches) == 1:
            selected = matches[0]

        else:
            # Multiple possible columns require user review.
            continue

        mapping[required] = selected
        used_columns.add(selected)

    return mapping


def normalize_event_type(value):
    """
    Convert known authentication event types.

    Windows examples:
        4624 -> LogOn (successful logon)
        4625 -> LogOn (failed logon)

    These IDs are interpreted only when supplied
    in an event-type field.
    """

    text = str(value).strip().lower()

    logon_values = {
        "logon",
        "log_on",
        "login",
        "log_in",
        "authentication",
        "authenticate",
        "4624",
        "4625",
    }

    logoff_values = {
        "logoff",
        "log_off",
        "logout",
        "log_out",
        "4634",
        "4647",
    }

    if text in logon_values:
        return "LogOn"

    if text in logoff_values:
        return "LogOff"

    return None


def normalize_outcome(value):
    """
    Convert known authentication outcomes.

    Unrecognized values return None so that
    unsupported data is not silently misclassified.
    """

    text = str(value).strip().lower()

    success_values = {
        "success",
        "successful",
        "succeeded",
        "passed",
        "ok",
        "true",
        "1",
    }

    failure_values = {
        "fail",
        "failed",
        "failure",
        "denied",
        "rejected",
        "false",
        "0",
    }

    if text in success_values:
        return "Success"

    if text in failure_values:
        return "Fail"

    return None


def normalize_timestamp(series):
    """
    Convert timestamps to numeric seconds.

    Supports:
        - Numeric timestamps already in seconds
        - ISO 8601 date/time strings
        - Other unambiguous dates recognized by pandas

    Numeric timestamps are assumed to be seconds.
    Unix milliseconds and other units require
    explicit conversion before normalization.
    """

    numeric = pd.to_numeric(
        series,
        errors="coerce",
    )

    if numeric.notna().all():
        return numeric.astype(float)

    dates = pd.to_datetime(
        series,
        errors="coerce",
        utc=True,
        format="mixed",
    )

    if dates.isna().any():
        raise ValueError(
            "Some timestamps could not be interpreted. "
            "Use numeric seconds or a supported "
            "date/time format."
        )

    return dates.map(
        lambda value: value.timestamp()
    ).astype(float)


def normalize_logs(df, column_mapping=None):
    """
    Normalize uploaded authentication CSV data.

    Parameters:
        df:
            Uploaded pandas DataFrame.

        column_mapping:
            Optional mapping:
            {
                "timestamp": "Time",
                "source_computer": "Source_IP",
                ...
            }

    Returns:
        pandas.DataFrame with standardized columns.

    Raises:
        ValueError for missing, ambiguous, or
        unsupported data.
    """

    if not isinstance(df, pd.DataFrame):
        raise ValueError(
            "Input must be a pandas DataFrame."
        )

    if df.empty:
        raise ValueError(
            "The uploaded dataset is empty."
        )

    if not df.columns.is_unique:
        raise ValueError(
            "The CSV contains duplicate column names."
        )

    if column_mapping is None:
        column_mapping = detect_column_mapping(
            df.columns
        )

    missing = [
        required
        for required in REQUIRED_COLUMNS
        if required not in column_mapping
    ]

    if missing:
        raise ValueError(
            "Missing or ambiguous column mappings: "
            + ", ".join(missing)
            + ". Select the correct source columns."
        )

    selected_columns = [
        column_mapping[required]
        for required in REQUIRED_COLUMNS
    ]

    if len(set(selected_columns)) != len(
        selected_columns
    ):
        raise ValueError(
            "Each required field must map to "
            "a different source column."
        )

    unknown = [
        column
        for column in selected_columns
        if column not in df.columns
    ]

    if unknown:
        raise ValueError(
            "Mapped source columns not found: "
            + ", ".join(map(str, unknown))
        )

    reverse_mapping = {
        source: standard
        for standard, source in column_mapping.items()
        if standard in REQUIRED_COLUMNS
    }

    normalized = (
        df[selected_columns]
        .copy()
        .rename(columns=reverse_mapping)
    )

    normalized = normalized[
        REQUIRED_COLUMNS
    ]

    # Reject missing identity and host values.
    identity_columns = [
        "source_computer",
        "source_account",
        "destination_computer",
    ]

    for column in identity_columns:
        if normalized[column].isna().any():
            raise ValueError(
                f"Missing values in {column}."
            )

        normalized[column] = (
            normalized[column]
            .astype(str)
            .str.strip()
        )

        if normalized[column].eq("").any():
            raise ValueError(
                f"Empty values in {column}."
            )

    # Convert event types.
    normalized["event_type"] = (
        normalized["event_type"]
        .map(normalize_event_type)
    )

    # Convert outcomes.
    normalized["outcome"] = (
        normalized["outcome"]
        .map(normalize_outcome)
    )

    # Windows event IDs 4624 and 4625 carry
    # an outcome in addition to their event type.
    # Check for contradictions instead of guessing.
    raw_event_values = df[
        column_mapping["event_type"]
    ].astype(str).str.strip()

    for index in normalized.index:

        raw_id = raw_event_values.loc[index]

        if raw_id == "4624":
            expected = "Success"

        elif raw_id == "4625":
            expected = "Fail"

        else:
            continue

        actual = normalized.at[index, "outcome"]

        if actual is not None and actual != expected:
            raise ValueError(
                "Conflicting event ID and outcome "
                f"at row index {index}."
            )

        normalized.at[index, "outcome"] = expected

    if normalized["event_type"].isna().any():
        raise ValueError(
            "Unsupported event types detected. "
            "Expected LogOn, LogOff, or supported "
            "Windows authentication event IDs."
        )

    if normalized["outcome"].isna().any():
        raise ValueError(
            "Unsupported authentication outcomes. "
            "Expected values such as Success or Fail."
        )

    # Convert timestamps.
    normalized["timestamp"] = (
        normalize_timestamp(
            normalized["timestamp"]
        )
    )

    normalized = normalized.sort_values(
        "timestamp",
        kind="stable",
    ).reset_index(drop=True)

    return normalized
