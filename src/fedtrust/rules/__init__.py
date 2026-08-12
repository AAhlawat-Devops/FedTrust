"""Rule package — importing this triggers registration of all rules."""

from . import aws_rules
from . import gcp_rules

__all__ = ["aws_rules", "gcp_rules"]
