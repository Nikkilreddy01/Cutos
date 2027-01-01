import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from agents.verifier.batch_consumer import consume_batches


class BatchTests(unittest.IsolatedAsyncioTestCase):
    async def test_shutdown_during_poll(self):
        for fail in [False, True]:
            stop = asyncio.Event()
            consumer = Mock()
            consumer.commit = AsyncMock()

            async def getmany(**kwargs):
                stop.set()
                return {"partition": [SimpleNamespace(offset=3), SimpleNamespace(offset=4)]}

            consumer.getmany = getmany
            handled = []

            async def process(msg):
                handled.append(msg.offset)
                if msg.offset == 3 and fail:
                    raise RuntimeError

            await consume_batches(consumer, stop, process, 10)
            self.assertEqual(handled, [3, 4])
            if fail:
                consumer.commit.assert_not_called()
            else:
                consumer.commit.assert_awaited_once_with({"partition": 5})
