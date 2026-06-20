import networkx as nx

G = nx.DiGraph()

def build_graph(unified):
    for user, info in unified.items():
        G.add_node(user, type="user")

        if info.get("role"):
            G.add_edge(user, info["role"], type="HAS_ROLE")

        if info.get("apps"):
            for app in info["apps"].split(";"):
                G.add_edge(user, app, type="HAS_ACCESS")

    return G