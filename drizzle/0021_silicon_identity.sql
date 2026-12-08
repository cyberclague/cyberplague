ALTER TABLE `trustAnchors` ADD `siliconFingerprint` varchar(64);--> statement-breakpoint
ALTER TABLE `trustAnchors` ADD `siliconClassFingerprint` varchar(64);--> statement-breakpoint
ALTER TABLE `trustAnchors` ADD `siliconFingerprintVersion` int DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE `trustAnchors` ADD `siliconFingerprintBoundAt` timestamp;--> statement-breakpoint
ALTER TABLE `trustLeases` ADD `siliconFingerprint` varchar(64);--> statement-breakpoint
CREATE INDEX `trust_anchors_app_silicon_idx` ON `trustAnchors` (`appId`,`siliconFingerprint`);--> statement-breakpoint
CREATE INDEX `trust_anchors_app_silicon_class_idx` ON `trustAnchors` (`appId`,`siliconClassFingerprint`);
