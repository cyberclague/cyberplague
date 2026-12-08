CREATE TABLE `capabilityEvents` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`subject` varchar(64) NOT NULL,
	`capabilityKey` varchar(80) NOT NULL,
	`status` enum('resolved','fallback','missing','abi_mismatch','platform_mismatch','version_mismatch','disabled','manifest_error') NOT NULL,
	`buildId` varchar(80),
	`abiVersion` varchar(32),
	`appVersion` varchar(40),
	`platform` varchar(20),
	`detail` varchar(255),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `capabilityEvents_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `runtimeCapabilities` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`key` varchar(80) NOT NULL,
	`name` varchar(160) NOT NULL,
	`description` varchar(255),
	`category` varchar(40) NOT NULL DEFAULT 'general',
	`abiVersion` varchar(32) NOT NULL DEFAULT '1',
	`status` enum('active','deprecated','disabled') NOT NULL DEFAULT 'active',
	`platformsJson` json,
	`minAppVersion` varchar(40),
	`maxAppVersion` varchar(40),
	`paramsSchemaJson` json,
	`fallbackJson` json,
	`metadataJson` json,
	`version` int NOT NULL DEFAULT 1,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `runtimeCapabilities_id` PRIMARY KEY(`id`),
	CONSTRAINT `runtime_capabilities_app_key_unique` UNIQUE(`appId`,`key`)
);
--> statement-breakpoint
CREATE INDEX `capability_events_app_created_idx` ON `capabilityEvents` (`appId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `capability_events_app_key_idx` ON `capabilityEvents` (`appId`,`capabilityKey`);--> statement-breakpoint
CREATE INDEX `capability_events_app_status_idx` ON `capabilityEvents` (`appId`,`status`);--> statement-breakpoint
CREATE INDEX `runtime_capabilities_app_status_idx` ON `runtimeCapabilities` (`appId`,`status`);--> statement-breakpoint
CREATE INDEX `runtime_capabilities_app_category_idx` ON `runtimeCapabilities` (`appId`,`category`);