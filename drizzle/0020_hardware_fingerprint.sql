ALTER TABLE `trustAnchors` ADD `hardwareFingerprint` varchar(64);--> statement-breakpoint
ALTER TABLE `trustAnchors` ADD `fingerprintVersion` int DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE `trustAnchors` ADD `fingerprintBoundAt` timestamp;--> statement-breakpoint
ALTER TABLE `trustLeases` ADD `hardwareFingerprint` varchar(64);--> statement-breakpoint
CREATE INDEX `trust_anchors_app_fingerprint_idx` ON `trustAnchors` (`appId`,`hardwareFingerprint`);