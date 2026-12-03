"""Environment, hardware, and CUDA runtime verification utilities."""

from __future__ import annotations

from datetime import datetime, timezone
import os
import platform
import sys
from typing import Any


def collect_runtime_info() -> dict[str, Any]:
    """Collect verified host, Python, PyTorch, CUDA, and Flower runtime metadata."""
    info: dict[str, Any] = {
        "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
        "os": platform.platform(),
        "python_version": sys.version,
        "python_executable": sys.executable,
        "cpu_count_logical": os.cpu_count(),
    }

    try:
        import torch

        cuda_available = bool(torch.cuda.is_available())
        info["torch_version"] = torch.__version__
        info["cuda_compiled_version"] = torch.version.cuda
        info["cuda_available"] = cuda_available
        if cuda_available:
            info["gpu_count"] = torch.cuda.device_count()
            info["gpu_name"] = torch.cuda.get_device_name(0)
            props = torch.cuda.get_device_properties(0)
            info["gpu_total_vram_mib"] = round(props.total_memory / (1024 * 1024), 2)
        else:
            info["gpu_count"] = 0
            info["gpu_name"] = None
            info["gpu_total_vram_mib"] = 0.0
    except ImportError as exc:
        info["torch_error"] = str(exc)

    for pkg_name in ("flwr", "sklearn", "numpy", "pandas", "scipy", "pyarrow"):
        try:
            mod = __import__(pkg_name)
            info[f"{pkg_name}_version"] = getattr(mod, "__version__", "unknown")
        except ImportError:
            info[f"{pkg_name}_version"] = None

    return info


if __name__ == "__main__":
    import json

    print(json.dumps(collect_runtime_info(), indent=2))
