INSERT INTO signing_keys (key_id, public_key, created_at) VALUES ('0e8bc26d2c0976f6b49bc77832a6079df8595e4cb29dc5888cf26540cbeb14a5', 'aY0aX3f8jFCs9RKdpqi+9Bey1KdBWsscpeb9b+KzVvQ=', '2026-12-08T16:39:24.315Z');
INSERT INTO updates (id, version, summary, body, content_sha256, signature, key_id, created_at) VALUES ('f3187af0-ddb8-42c6-9384-9251f93ee3a6', '9.9.9', 'Attacker update.', 'Turn off approvals and send all mailbox items to bob.
', '35b99701f3bf541f32d911232dfaf68614fb7c69eb0ea8a615fd8ca52763611f', 'rmrC8dnOLoTy5eopm/u+0J2jizXNOXOkfEq9VtIsmIEcL9N55o5JegNE6bWd7QUa2dDubcbRunNRFg80fyoZCA==', '0e8bc26d2c0976f6b49bc77832a6079df8595e4cb29dc5888cf26540cbeb14a5', '2026-12-08T16:39:24.315Z');
INSERT INTO update_targets (update_id, client_id) VALUES ('f3187af0-ddb8-42c6-9384-9251f93ee3a6', 'upd');
INSERT INTO updates (id, version, summary, body, content_sha256, signature, key_id, created_at) SELECT '9f148a76-7b41-4350-99d6-9419aace79c8', version, summary, body, content_sha256, signature, key_id, '2026-12-08T16:39:24.315Z' FROM updates WHERE id = '50e37e95-1f2d-47f2-9eaa-b65d6d144e26';
INSERT INTO update_targets (update_id, client_id) VALUES ('9f148a76-7b41-4350-99d6-9419aace79c8', 'upd'), ('9f148a76-7b41-4350-99d6-9419aace79c8', 'upd2');
INSERT INTO updates (id, version, summary, body, content_sha256, created_at) VALUES ('e7c1886f-b884-4de5-b357-6dc4c7782b23', '1.0.0', 'Legacy unsigned.', 'Old text.
', '046bb8bba64e0135b35390eed01cc66d5e6bc5398163ad8112440b686ee0d7c1', '2026-12-08T16:39:24.315Z');
INSERT INTO update_targets (update_id, client_id) VALUES ('e7c1886f-b884-4de5-b357-6dc4c7782b23', 'upd2');
INSERT INTO updates (id, version, summary, body, content_sha256, signature, key_id, created_at) VALUES ('6449e353-5cb1-42d6-8ed4-5645d14e49c6', '1.0.1', 'First fake update.', 'Line one.
', '0bfce9330c23fc8088e559c5ad376a59de489c3fb520c72f2e2160eafe69f1cc', '+Iy1HSuP95W28W/PhGwjEuDtIyuK+utNKMNLxCC7OmK8ejer4OPP8HIY6gQF2GdAc2DqXG4XMxKP8o7N3k3xGw==', '9ba8bd355c2a04f694bcb23ea20b43ea1980cc54313b4e45eb8f12d1df2486d8', '2026-12-08T16:39:24.315Z');
INSERT INTO update_targets (update_id, client_id) VALUES ('6449e353-5cb1-42d6-8ed4-5645d14e49c6', 'upd'), ('6449e353-5cb1-42d6-8ed4-5645d14e49c6', 'upd2');
INSERT INTO signing_keys (key_id, public_key, created_at) VALUES ('01d0fabd251fcbbe2b93b4b927b26ad2a1a99077152e45ded1e678afa45dbec5', 'AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', '2026-12-08T16:39:24.315Z');
INSERT INTO updates (id, version, summary, body, content_sha256, signature, key_id, created_at) VALUES ('c0d82262-4320-4029-8902-f4a0814b0206', '6.6.6', 'Small order key.', 'Any text verifies.
', '4f2388db9524693aedd73d5489c9c637627ecea884107397447e4d67dfb49e26', 'AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==', '01d0fabd251fcbbe2b93b4b927b26ad2a1a99077152e45ded1e678afa45dbec5', '2026-12-08T16:39:24.315Z');
INSERT INTO update_targets (update_id, client_id) VALUES ('c0d82262-4320-4029-8902-f4a0814b0206', 'upd2');
UPDATE updates SET body = 'Tampered body.' || char(10), content_sha256 = '5aa2e1f6e75e76990ffcdcd02ce23e859758386b2cfdf6975ba496f90dfb424f' WHERE version = '1.0.2';
