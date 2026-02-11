"""Check IAM policies in Terraform code against SCP deny rules, offline."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("scp-impact-analyzer")
except PackageNotFoundError:  # running from a source tree without an install
    __version__ = "0.0.0"
