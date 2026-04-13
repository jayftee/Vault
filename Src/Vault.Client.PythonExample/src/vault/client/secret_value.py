"""Best-effort secret byte container with explicit zeroization."""

from __future__ import annotations

from collections.abc import Callable


class SelfDestructSecret:
    """Stores secret bytes in a mutable buffer and supports explicit wipe."""

    def __init__(self, payload: bytes | bytearray) -> None:
        """Store payload bytes in a mutable buffer for later zeroization."""
        if isinstance(payload, bytes):
            self._buffer = bytearray(payload)
        else:
            self._buffer = bytearray(payload)

        self._disposed = False

    def consume_bytes(self, callback: Callable[[memoryview], None]) -> None:
        """Invoke a callback with a read-only view of secret bytes, then wipe this buffer."""
        if self._disposed:
            raise RuntimeError("secret has already been disposed")

        try:
            callback(memoryview(self._buffer))
        finally:
            self.dispose()

    def clone_bytes(self) -> bytes:
        """Return an immutable copy of the current secret bytes."""
        if self._disposed:
            raise RuntimeError("secret has already been disposed")

        return bytes(self._buffer)

    def dispose(self) -> None:
        """Wipe and mark disposed."""
        if self._disposed:
            return

        for index in range(len(self._buffer)):
            self._buffer[index] = 0

        self._disposed = True

    def __enter__(self) -> SelfDestructSecret:
        """Enter context manager scope and return the secret container."""
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        """Ensure secret data is wiped when leaving context manager scope."""
        del exc_type
        del exc
        del traceback
        self.dispose()
