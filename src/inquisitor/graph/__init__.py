"""Graph-based composite capability modeling, flow analysis, regression, and visualization."""

from inquisitor.graph.analyzer import analyze_potential_paths
from inquisitor.graph.builder import build_capability_graph
from inquisitor.graph.models import (
    REACHABILITY_DISCLAIMER,
    CapabilityGraph,
    CapabilityGraphDiff,
    CapabilityGraphSummary,
    DataClassification,
    DeploymentContext,
    EdgeKind,
    FlowPathType,
    GraphChangeSignificance,
    GraphEdge,
    GraphEvidenceRef,
    GraphNode,
    GraphRegressionFinding,
    InferenceBasis,
    NodeKind,
    PotentialFlowPath,
)
from inquisitor.graph.regression import compare_capability_graphs
from inquisitor.graph.visualizer import render_capability_graph_html, render_capability_graph_svg

__all__ = [
    "REACHABILITY_DISCLAIMER",
    "CapabilityGraph",
    "CapabilityGraphDiff",
    "CapabilityGraphSummary",
    "DataClassification",
    "DeploymentContext",
    "EdgeKind",
    "FlowPathType",
    "GraphChangeSignificance",
    "GraphEdge",
    "GraphEvidenceRef",
    "GraphNode",
    "GraphRegressionFinding",
    "InferenceBasis",
    "NodeKind",
    "PotentialFlowPath",
    "analyze_potential_paths",
    "build_capability_graph",
    "compare_capability_graphs",
    "render_capability_graph_html",
    "render_capability_graph_svg",
]
