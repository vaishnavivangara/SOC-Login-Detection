
import networkx as nx
import pandas as pd


def build_authentication_graph(events):
    """
    Build a network graph from authentication logs.

    Nodes:
        - Source computers
        - User accounts
        - Destination computers

    Edges:
        - Source computer -> User account
        - User account -> Destination computer
    """

    graph = nx.DiGraph()

    required_columns = [
        "source_computer",
        "source_account",
        "destination_computer",
        "event_type",
        "outcome",
    ]

    missing = [
        column
        for column in required_columns
        if column not in events.columns
    ]

    if missing:
        raise ValueError(
            "Missing required columns: "
            + ", ".join(missing)
        )

    for event in events.itertuples(index=False):

        if event.event_type != "LogOn":
            continue

        source = f"source:{event.source_computer}"
        account = f"account:{event.source_account}"
        destination = (
            f"destination:{event.destination_computer}"
        )

        graph.add_node(
            source,
            label=event.source_computer,
            node_type="Source Computer",
        )

        graph.add_node(
            account,
            label=event.source_account,
            node_type="User Account",
        )

        graph.add_node(
            destination,
            label=event.destination_computer,
            node_type="Destination Computer",
        )

        connections = [
            (source, account),
            (account, destination),
        ]

        for start, end in connections:
            if graph.has_edge(start, end):
                graph[start][end]["total_events"] += 1
            else:
                graph.add_edge(
                    start,
                    end,
                    total_events=1,
                )

            if event.outcome == "Fail":
                graph[start][end]["failed_events"] = (
                    graph[start][end].get(
                        "failed_events", 0
                    ) + 1
                )

            elif event.outcome == "Success":
                graph[start][end]["success_events"] = (
                    graph[start][end].get(
                        "success_events", 0
                    ) + 1
                )

    return graph


def get_network_statistics(graph):
    """
    Return summary statistics about the graph.
    """

    source_count = sum(
        1
        for _, data in graph.nodes(data=True)
        if data.get("node_type") == "Source Computer"
    )

    account_count = sum(
        1
        for _, data in graph.nodes(data=True)
        if data.get("node_type") == "User Account"
    )

    destination_count = sum(
        1
        for _, data in graph.nodes(data=True)
        if data.get("node_type")
        == "Destination Computer"
    )

    return {
        "total_nodes": graph.number_of_nodes(),
        "total_connections": graph.number_of_edges(),
        "source_computers": source_count,
        "user_accounts": account_count,
        "destination_computers": destination_count,
    }


def get_network_connections(graph):
    """
    Convert graph connections into a DataFrame.
    """

    connections = []

    for source, destination, data in graph.edges(
        data=True
    ):
        connections.append({
            "source": graph.nodes[source].get(
                "label", source
            ),
            "destination": graph.nodes[destination].get(
                "label", destination
            ),
            "total_events": data.get(
                "total_events", 0
            ),
            "failed_events": data.get(
                "failed_events", 0
            ),
            "success_events": data.get(
                "success_events", 0
            ),
        })

    return pd.DataFrame(
        connections,
        columns=[
            "source",
            "destination",
            "total_events",
            "failed_events",
            "success_events",
        ],
    )
