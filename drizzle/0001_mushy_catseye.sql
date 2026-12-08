CREATE TABLE `activity` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int,
	`actor` varchar(120) NOT NULL,
	`action` varchar(80) NOT NULL,
	`entity` varchar(40) NOT NULL,
	`entityId` varchar(80),
	`metaJson` json,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `activity_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `apiKeys` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`name` varchar(120) NOT NULL,
	`prefix` varchar(32) NOT NULL,
	`hash` varchar(64) NOT NULL,
	`scopesJson` json,
	`lastUsedAt` timestamp,
	`revokedAt` timestamp,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `apiKeys_id` PRIMARY KEY(`id`),
	CONSTRAINT `api_keys_hash_unique` UNIQUE(`hash`)
);
--> statement-breakpoint
CREATE TABLE `apps` (
	`id` int AUTO_INCREMENT NOT NULL,
	`slug` varchar(64) NOT NULL,
	`name` varchar(120) NOT NULL,
	`description` text,
	`status` enum('active','archived') NOT NULL DEFAULT 'active',
	`publicRead` boolean NOT NULL DEFAULT false,
	`allowedOrigins` json,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `apps_id` PRIMARY KEY(`id`),
	CONSTRAINT `apps_slug_unique` UNIQUE(`slug`)
);
--> statement-breakpoint
CREATE TABLE `assets` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`key` varchar(120) NOT NULL,
	`name` varchar(255) NOT NULL,
	`kind` varchar(32) NOT NULL DEFAULT 'file',
	`mime` varchar(128) NOT NULL DEFAULT 'application/octet-stream',
	`size` int NOT NULL DEFAULT 0,
	`url` varchar(512) NOT NULL,
	`storageKey` varchar(512) NOT NULL,
	`folder` varchar(120) NOT NULL DEFAULT '/',
	`metadataJson` json,
	`tagsJson` json,
	`version` int NOT NULL DEFAULT 1,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `assets_id` PRIMARY KEY(`id`),
	CONSTRAINT `assets_app_key_unique` UNIQUE(`appId`,`key`)
);
--> statement-breakpoint
CREATE TABLE `collections` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`slug` varchar(64) NOT NULL,
	`name` varchar(120) NOT NULL,
	`description` text,
	`schemaJson` json,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `collections_id` PRIMARY KEY(`id`),
	CONSTRAINT `collections_app_slug_unique` UNIQUE(`appId`,`slug`)
);
--> statement-breakpoint
CREATE TABLE `configVersions` (
	`id` int AUTO_INCREMENT NOT NULL,
	`configId` int NOT NULL,
	`version` int NOT NULL,
	`valueJson` json,
	`note` varchar(255),
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `configVersions_id` PRIMARY KEY(`id`),
	CONSTRAINT `config_versions_config_version_unique` UNIQUE(`configId`,`version`)
);
--> statement-breakpoint
CREATE TABLE `configs` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`environment` enum('development','staging','production') NOT NULL DEFAULT 'production',
	`key` varchar(80) NOT NULL,
	`draftJson` json,
	`valueJson` json,
	`version` int NOT NULL DEFAULT 0,
	`updatedBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `configs_id` PRIMARY KEY(`id`),
	CONSTRAINT `configs_app_env_key_unique` UNIQUE(`appId`,`environment`,`key`)
);
--> statement-breakpoint
CREATE TABLE `items` (
	`id` int AUTO_INCREMENT NOT NULL,
	`collectionId` int NOT NULL,
	`itemKey` varchar(120) NOT NULL,
	`dataJson` json,
	`status` enum('draft','published') NOT NULL DEFAULT 'draft',
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `items_id` PRIMARY KEY(`id`),
	CONSTRAINT `items_collection_key_unique` UNIQUE(`collectionId`,`itemKey`)
);
--> statement-breakpoint
CREATE TABLE `libraries` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int,
	`slug` varchar(64) NOT NULL,
	`name` varchar(120) NOT NULL,
	`description` text,
	`version` varchar(32) NOT NULL DEFAULT '0.1.0',
	`entryUrl` varchar(512),
	`manifestJson` json,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `libraries_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `libraryVersions` (
	`id` int AUTO_INCREMENT NOT NULL,
	`libraryId` int NOT NULL,
	`version` varchar(32) NOT NULL,
	`entryUrl` varchar(512),
	`manifestJson` json,
	`note` varchar(255),
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `libraryVersions_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `releases` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`environment` enum('development','staging','production') NOT NULL DEFAULT 'production',
	`version` int NOT NULL,
	`bundleJson` longtext NOT NULL,
	`note` varchar(255),
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `releases_id` PRIMARY KEY(`id`),
	CONSTRAINT `releases_app_env_version_unique` UNIQUE(`appId`,`environment`,`version`)
);
--> statement-breakpoint
CREATE TABLE `workspace` (
	`id` int AUTO_INCREMENT NOT NULL,
	`name` varchar(120) NOT NULL DEFAULT 'CyberPlague',
	`logoUrl` varchar(512),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `workspace_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE INDEX `activity_app_idx` ON `activity` (`appId`);--> statement-breakpoint
CREATE INDEX `activity_created_idx` ON `activity` (`createdAt`);--> statement-breakpoint
CREATE INDEX `api_keys_app_idx` ON `apiKeys` (`appId`);--> statement-breakpoint
CREATE INDEX `assets_app_idx` ON `assets` (`appId`);--> statement-breakpoint
CREATE INDEX `collections_app_idx` ON `collections` (`appId`);--> statement-breakpoint
CREATE INDEX `config_versions_config_idx` ON `configVersions` (`configId`);--> statement-breakpoint
CREATE INDEX `configs_app_idx` ON `configs` (`appId`);--> statement-breakpoint
CREATE INDEX `items_collection_idx` ON `items` (`collectionId`);--> statement-breakpoint
CREATE INDEX `libraries_app_idx` ON `libraries` (`appId`);--> statement-breakpoint
CREATE INDEX `libraries_slug_idx` ON `libraries` (`slug`);--> statement-breakpoint
CREATE INDEX `library_versions_library_idx` ON `libraryVersions` (`libraryId`);--> statement-breakpoint
CREATE INDEX `releases_app_idx` ON `releases` (`appId`);