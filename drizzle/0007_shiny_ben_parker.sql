CREATE TABLE `hotfixBundles` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`channel` varchar(40) NOT NULL DEFAULT 'stable',
	`platform` varchar(20) NOT NULL DEFAULT 'android',
	`version` int NOT NULL DEFAULT 1,
	`minAppVersion` varchar(40),
	`maxAppVersion` varchar(40),
	`status` enum('draft','published','archived') NOT NULL DEFAULT 'draft',
	`payloadJson` json NOT NULL,
	`programKey` varchar(80),
	`notes` varchar(255),
	`sha256` varchar(64) NOT NULL,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	`publishedAt` timestamp,
	CONSTRAINT `hotfixBundles_id` PRIMARY KEY(`id`),
	CONSTRAINT `hotfix_bundles_app_version_unique` UNIQUE(`appId`,`channel`,`platform`,`version`)
);
--> statement-breakpoint
CREATE TABLE `hotfixEvents` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`bundleId` int NOT NULL,
	`subject` varchar(64) NOT NULL,
	`hwidHash` varchar(64),
	`platform` varchar(20),
	`appVersion` varchar(40),
	`status` enum('applied','failed','rejected') NOT NULL,
	`error` varchar(255),
	`latencyMs` int,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `hotfixEvents_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `runtimeMaps` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`key` varchar(80) NOT NULL,
	`platform` varchar(20) NOT NULL DEFAULT 'android',
	`appVersion` varchar(40) NOT NULL DEFAULT 'all',
	`version` int NOT NULL DEFAULT 1,
	`mapJson` json NOT NULL,
	`sha256` varchar(64) NOT NULL,
	`active` boolean NOT NULL DEFAULT true,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `runtimeMaps_id` PRIMARY KEY(`id`),
	CONSTRAINT `runtime_maps_app_key_unique` UNIQUE(`appId`,`key`,`platform`,`appVersion`)
);
--> statement-breakpoint
CREATE INDEX `hotfix_bundles_app_status_idx` ON `hotfixBundles` (`appId`,`status`);--> statement-breakpoint
CREATE INDEX `hotfix_bundles_app_channel_idx` ON `hotfixBundles` (`appId`,`channel`,`platform`);--> statement-breakpoint
CREATE INDEX `hotfix_events_app_bundle_idx` ON `hotfixEvents` (`appId`,`bundleId`);--> statement-breakpoint
CREATE INDEX `hotfix_events_app_created_idx` ON `hotfixEvents` (`appId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `runtime_maps_app_active_idx` ON `runtimeMaps` (`appId`,`active`);