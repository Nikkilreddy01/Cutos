"""At-least-once processing shared by the investigation and verification stages."""
import asyncio
import logging

log = logging.getLogger(__name__)


async def consume_batches(consumer, stopping, handle, batch_size):
    """Finish fetched records before committing explicit next offsets.

    A failed handler stalls this batch. Retry only failed records while still
    assigned. On cancellation a successor replays from the last broker commit.
    """
    while not stopping.is_set():
        try:
            batches = await consumer.getmany(timeout_ms=500, max_records=batch_size)
        except Exception:
            log.exception("Broker poll failed")
            await asyncio.sleep(1)
            continue
        offsets = {tp: records[-1].offset + 1 for tp, records in batches.items() if records}
        pending = [(tp, record) for tp, records in batches.items() for record in records]
        if not pending:
            continue
        delay = 1
        while pending:
            outcomes = await asyncio.gather(*(handle(msg) for _, msg in pending), return_exceptions=True)
            pending = [pair for pair, result in zip(pending, outcomes) if isinstance(result, BaseException)]
            if pending:
                log.warning("Retrying %d records before committing offsets", len(pending))
                if stopping.is_set():
                    return
                await asyncio.sleep(delay)
                delay = min(delay * 2, 15)
                assigned = consumer.assignment()
                pending = [(tp, msg) for tp, msg in pending if tp in assigned]
                offsets = {tp: value for tp, value in offsets.items() if tp in assigned}
        if offsets:
            try:
                await consumer.commit(offsets)
            except Exception:
                # All these records were processed. A rebalance may replay them.
                log.exception("Batch commit failed, redelivery possible")
