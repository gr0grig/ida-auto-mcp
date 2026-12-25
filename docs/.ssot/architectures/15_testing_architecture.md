# 15. Testing Architecture

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Regression layers

1. Offline Python tests cover the [registry](../../../tests/test_registry.py), [router](../../../tests/test_router.py), [cache](../../../tests/test_cache.py), [plugin lifecycle](../../../tests/test_plugin_headless_detection.py), [tool schemas](../../../tests/test_static_tool_schemas.py) and [server dispatch](../../../tests/test_server_integration.py).
2. Headless checks use a separate IDA Library process per disposable database. See [test setup](../../recovery-workflows.md#implementation-and-regression-tests) and [original scenarios](../../original-scenarios.md).
3. GUI checks use the [isolated desktop harness](../../../scripts/ida_gui_tests.py). Verify isolation in each process. Stop if a separate desktop is unavailable. See [dialog checks](../../recovery-workflows.md#gui-dialog-checks) and [manual startup tests](../../../tests/test_manual_reopen.py).

Read the [release matrix](../../remaining-recovery-work.md#full-gui-and-headless-regression) together with the [per-tool cases](../../tool-test-coverage.csv). A recorded successful call covers its tested inputs. The headless suite also verifies rejection of GUI-only operations.
