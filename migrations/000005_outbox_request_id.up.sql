-- The resolver hook finds the delivery row a request_id names (TDD-06 §6 rule 1). Request ids are
-- unique by construction (<challenge id>:<send number>, or the row id for a notice), and the
-- notification service uses them as idempotency keys; the index makes that a fact and keeps the
-- lookup off a scan of the outbox. Events are not indexed.
CREATE UNIQUE INDEX outbox_delivery_request ON outbox ((body->>'request_id')) WHERE destination = 'delivery';
