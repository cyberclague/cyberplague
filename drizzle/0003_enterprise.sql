CREATE TABLE `announcements` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`title` varchar(160) NOT NULL,
	`body` text NOT NULL,
	`severity` enum('info','warning','critical') NOT NULL DEFAULT 'info',
	`audienceTagsJson` json,
	`startsAt` timestamp,
	`endsAt` timestamp,
	`active` boolean NOT NULL DEFAULT true,
	`dismissible` boolean NOT NULL DEFAULT true,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `announcements_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `appSecurity` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`heartbeatEnabled` boolean NOT NULL DEFAULT false,
	`heartbeatIntervalSec` int NOT NULL DEFAULT 600,
	`heartbeatGraceSec` int NOT NULL DEFAULT 120,
	`payloadProtection` boolean NOT NULL DEFAULT false,
	`payloadKey` varchar(128),
	`forceUpdate` boolean NOT NULL DEFAULT false,
	`minAppVersion` varchar(40),
	`forceUpdateMessage` varchar(255) NOT NULL DEFAULT 'Atualize o aplicativo para continuar.',
	`hwidEnforcement` boolean NOT NULL DEFAULT true,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `appSecurity_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_security_app_unique` UNIQUE(`appId`)
);
--> statement-breakpoint
CREATE TABLE `assetLinks` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`assetId` int NOT NULL,
	`tokenHash` varchar(64) NOT NULL,
	`expiresAt` timestamp NOT NULL,
	`maxDownloads` int,
	`downloads` int NOT NULL DEFAULT 0,
	`revokedAt` timestamp,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `assetLinks_id` PRIMARY KEY(`id`),
	CONSTRAINT `asset_links_token_unique` UNIQUE(`tokenHash`)
);
--> statement-breakpoint
CREATE TABLE `configVariants` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`name` varchar(120) NOT NULL,
	`groupSlug` varchar(64),
	`devicePattern` varchar(120),
	`payloadJson` json NOT NULL,
	`priority` int NOT NULL DEFAULT 100,
	`enabled` boolean NOT NULL DEFAULT true,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `configVariants_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `errorLogs` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`hwid` varchar(128),
	`memberKey` varchar(120),
	`level` enum('warn','error','fatal') NOT NULL DEFAULT 'error',
	`message` varchar(1000) NOT NULL,
	`stack` text,
	`fingerprint` varchar(40),
	`appVersion` varchar(40),
	`deviceModel` varchar(120),
	`osVersion` varchar(40),
	`contextJson` json,
	`resolved` boolean NOT NULL DEFAULT false,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `errorLogs_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `fileReports` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`hwid` varchar(128),
	`memberKey` varchar(120),
	`deviceModel` varchar(120),
	`osVersion` varchar(40),
	`appVersion` varchar(40),
	`rootPath` varchar(255),
	`filesJson` json NOT NULL,
	`configsJson` json,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `fileReports_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `hwidBans` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`hwid` varchar(128) NOT NULL,
	`reason` varchar(255),
	`active` boolean NOT NULL DEFAULT true,
	`expiresAt` timestamp,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `hwidBans_id` PRIMARY KEY(`id`),
	CONSTRAINT `hwid_bans_app_hwid_unique` UNIQUE(`appId`,`hwid`)
);
--> statement-breakpoint
CREATE TABLE `scheduledChanges` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`name` varchar(160) NOT NULL,
	`action` varchar(40) NOT NULL,
	`payloadJson` json NOT NULL,
	`runAt` timestamp NOT NULL,
	`status` enum('pending','running','applied','failed','canceled') NOT NULL DEFAULT 'pending',
	`lastError` varchar(500),
	`appliedAt` timestamp,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `scheduledChanges_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
ALTER TABLE `assets` ADD `requiredTagsJson` json;--> statement-breakpoint
ALTER TABLE `assets` ADD `protectedPayload` boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE `assets` ADD `sha256` varchar(64);--> statement-breakpoint
ALTER TABLE `audienceGroups` ADD `tagsJson` json;--> statement-breakpoint
CREATE INDEX `announcements_app_active_idx` ON `announcements` (`appId`,`active`);--> statement-breakpoint
CREATE INDEX `announcements_app_window_idx` ON `announcements` (`appId`,`startsAt`,`endsAt`);--> statement-breakpoint
CREATE INDEX `asset_links_app_idx` ON `assetLinks` (`appId`);--> statement-breakpoint
CREATE INDEX `asset_links_asset_idx` ON `assetLinks` (`assetId`);--> statement-breakpoint
CREATE INDEX `config_variants_app_idx` ON `configVariants` (`appId`);--> statement-breakpoint
CREATE INDEX `config_variants_group_idx` ON `configVariants` (`groupSlug`);--> statement-breakpoint
CREATE INDEX `error_logs_app_created_idx` ON `errorLogs` (`appId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `error_logs_fingerprint_idx` ON `errorLogs` (`appId`,`fingerprint`);--> statement-breakpoint
CREATE INDEX `error_logs_resolved_idx` ON `errorLogs` (`appId`,`resolved`);--> statement-breakpoint
CREATE INDEX `file_reports_app_created_idx` ON `fileReports` (`appId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `file_reports_hwid_idx` ON `fileReports` (`appId`,`hwid`);--> statement-breakpoint
CREATE INDEX `hwid_bans_app_active_idx` ON `hwidBans` (`appId`,`active`);--> statement-breakpoint
CREATE INDEX `scheduled_changes_app_idx` ON `scheduledChanges` (`appId`);--> statement-breakpoint
CREATE INDEX `scheduled_changes_status_run_idx` ON `scheduledChanges` (`status`,`runAt`);