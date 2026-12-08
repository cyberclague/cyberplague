CREATE TABLE `appShells` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`version` int NOT NULL,
	`status` enum('draft','published','archived') NOT NULL DEFAULT 'draft',
	`schemaJson` json NOT NULL,
	`sha256` varchar(64) NOT NULL,
	`signature` varchar(512),
	`keyId` varchar(32),
	`note` varchar(255),
	`publishedAt` timestamp,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `appShells_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_shells_app_version_unique` UNIQUE(`appId`,`version`)
);
--> statement-breakpoint
CREATE TABLE `shellEvents` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`subject` varchar(64) NOT NULL,
	`shellVersion` int NOT NULL DEFAULT 0,
	`eventType` varchar(40) NOT NULL,
	`screenId` varchar(80),
	`moduleId` varchar(80),
	`actionId` varchar(80),
	`status` varchar(24) NOT NULL DEFAULT 'ok',
	`detail` varchar(255),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `shellEvents_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE INDEX `app_shells_app_status_idx` ON `appShells` (`appId`,`status`);--> statement-breakpoint
CREATE INDEX `app_shells_app_created_idx` ON `appShells` (`appId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `shell_events_app_created_idx` ON `shellEvents` (`appId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `shell_events_app_type_idx` ON `shellEvents` (`appId`,`eventType`);--> statement-breakpoint
CREATE INDEX `shell_events_app_status_idx` ON `shellEvents` (`appId`,`status`);