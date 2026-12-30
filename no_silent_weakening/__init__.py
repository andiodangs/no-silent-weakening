"""No Silent Weakening — differential security-posture Check."""
from .scanner import Finding, scan_git, scan_pair, scan_trees

__all__ = ["Finding", "scan_git", "scan_pair", "scan_trees"]
__version__ = "0.1.0"
