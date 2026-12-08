CREATE TABLE `contractPatchEvents` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`patchId` int NOT NULL,
	`subject` varchar(64) NOT NULL,
	`hwidHash` varchar(64),
	`platform` varchar(20),
	`appVersion` varchar(40),
	`sourceContract` int,
	`targetContract` int,
	`status` enum('applied','failed','rejected') NOT NULL,
	`error` varchar(255),
	`latencyMs` int,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `contractPatchEvents_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `contractPatches` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`name` varchar(80) NOT NULL,
	`version` int NOT NULL DEFAULT 1,
	`sourceContract` int NOT NULL DEFAULT 1,
	`targetContract` int NOT NULL DEFAULT 3,
	`platform` varchar(20) NOT NULL DEFAULT 'any',
	`channel` varchar(40) NOT NULL DEFAULT 'stable',
	`minAppVersion` varchar(40),
	`maxAppVersion` varchar(40),
	`priority` int NOT NULL DEFAULT 0,
	`status` enum('draft','published','archived') NOT NULL DEFAULT 'draft',
	`operationsJson` json NOT NULL,
	`sha256` varchar(64) NOT NULL,
	`notes` varchar(255),
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	`publishedAt` timestamp,
	CONSTRAINT `contractPatches_id` PRIMARY KEY(`id`),
	CONSTRAINT `contract_patches_app_name_version_unique` UNIQUE(`appId`,`name`,`version`)
);
--> statement-breakpoint
CREATE INDEX `contract_patch_events_app_idx` ON `contractPatchEvents` (`appId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `contract_patch_events_patch_idx` ON `contractPatchEvents` (`patchId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `contract_patches_lookup_idx` ON `contractPatches` (`appId`,`status`,`platform`,`channel`);--> statement-breakpoint
CREATE INDEX `contract_patches_updated_idx` ON `contractPatches` (`appId`,`updatedAt`);