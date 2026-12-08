CREATE TABLE `assetEndpoints` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int,
	`name` varchar(80) NOT NULL,
	`baseUrl` varchar(512) NOT NULL,
	`priority` int NOT NULL DEFAULT 100,
	`enabled` boolean NOT NULL DEFAULT true,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `assetEndpoints_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `audienceGroups` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`slug` varchar(64) NOT NULL,
	`name` varchar(120) NOT NULL,
	`description` text,
	`channel` varchar(32) NOT NULL DEFAULT 'stable',
	`priority` int NOT NULL DEFAULT 0,
	`isDefault` boolean NOT NULL DEFAULT false,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `audienceGroups_id` PRIMARY KEY(`id`),
	CONSTRAINT `audience_groups_app_slug_unique` UNIQUE(`appId`,`slug`)
);
--> statement-breakpoint
CREATE TABLE `audienceMembers` (
	`id` int AUTO_INCREMENT NOT NULL,
	`groupId` int NOT NULL,
	`memberKey` varchar(120) NOT NULL,
	`label` varchar(120),
	`metadataJson` json,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `audienceMembers_id` PRIMARY KEY(`id`),
	CONSTRAINT `audience_members_group_member_unique` UNIQUE(`groupId`,`memberKey`)
);
--> statement-breakpoint
CREATE TABLE `deviceLogs` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`groupId` int,
	`memberKey` varchar(120),
	`deviceModel` varchar(120) NOT NULL,
	`manufacturer` varchar(80),
	`osName` varchar(32) NOT NULL DEFAULT 'Android',
	`osVersion` varchar(40) NOT NULL,
	`appVersion` varchar(40),
	`sdkVersion` varchar(40),
	`platform` varchar(32) NOT NULL DEFAULT 'android',
	`locale` varchar(20),
	`screen` varchar(40),
	`userAgent` varchar(512),
	`ipHash` varchar(64),
	`metadataJson` json,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `deviceLogs_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
ALTER TABLE `apps` ADD `systemStatus` enum('operational','maintenance','degraded') DEFAULT 'operational' NOT NULL;--> statement-breakpoint
ALTER TABLE `apps` ADD `statusMessage` varchar(255);--> statement-breakpoint
ALTER TABLE `apps` ADD `statusUpdatedAt` timestamp;--> statement-breakpoint
ALTER TABLE `assets` ADD `filename` varchar(255);--> statement-breakpoint
ALTER TABLE `assets` ADD `path` varchar(512);--> statement-breakpoint
UPDATE `assets` SET `filename` = `name` WHERE `filename` IS NULL;--> statement-breakpoint
UPDATE `assets` SET `path` = CASE
	WHEN `folder` IS NULL OR `folder` = '/' OR `folder` = '' THEN `name`
	ELSE CONCAT(TRIM(BOTH '/' FROM `folder`), '/', `name`)
END WHERE `path` IS NULL;--> statement-breakpoint
ALTER TABLE `releases` ADD `channel` varchar(32) DEFAULT 'stable' NOT NULL;--> statement-breakpoint
ALTER TABLE `workspace` ADD `killSwitch` boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE `workspace` ADD `killSwitchMessage` varchar(255) DEFAULT 'Manutenção Emergencial' NOT NULL;--> statement-breakpoint
ALTER TABLE `workspace` ADD `killSwitchUpdatedAt` timestamp;--> statement-breakpoint
ALTER TABLE `workspace` ADD `killSwitchUpdatedBy` varchar(120);--> statement-breakpoint
CREATE INDEX `asset_endpoints_app_idx` ON `assetEndpoints` (`appId`);--> statement-breakpoint
CREATE INDEX `asset_endpoints_enabled_idx` ON `assetEndpoints` (`enabled`);--> statement-breakpoint
CREATE INDEX `audience_groups_app_idx` ON `audienceGroups` (`appId`);--> statement-breakpoint
CREATE INDEX `audience_members_member_idx` ON `audienceMembers` (`memberKey`);--> statement-breakpoint
CREATE INDEX `audience_members_group_idx` ON `audienceMembers` (`groupId`);--> statement-breakpoint
CREATE INDEX `device_logs_app_created_idx` ON `deviceLogs` (`appId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `device_logs_model_idx` ON `deviceLogs` (`deviceModel`);--> statement-breakpoint
CREATE INDEX `device_logs_os_idx` ON `deviceLogs` (`osVersion`);--> statement-breakpoint
CREATE INDEX `releases_app_env_channel_idx` ON `releases` (`appId`,`environment`,`channel`);
