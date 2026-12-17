import threatweaver
from threatweaver import _core


def test_native_module_loads() -> None:
    assert _core.version() == threatweaver.__version__
