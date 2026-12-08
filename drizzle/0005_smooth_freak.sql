CREATE TABLE `appShadow` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`enabled` boolean NOT NULL DEFAULT false,
	`autoSnapshot` boolean NOT NULL DEFAULT true,
	`captureOnOpen` boolean NOT NULL DEFAULT true,
	`intervalSec` int NOT NULL DEFAULT 900,
	`maxRegions` int NOT NULL DEFAULT 32,
	`maxBytes` int NOT NULL DEFAULT 4194304,
	`restoreMode` enum('manual','auto','safe') NOT NULL DEFAULT 'manual',
	`conflictPolicy` enum('prefer_baseline','prefer_current','manual') NOT NULL DEFAULT 'prefer_baseline',
	`baselineSnapshotId` int,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `appShadow_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_shadow_app_unique` UNIQUE(`appId`)
);
--> statement-breakpoint
CREATE TABLE `runtimeModules` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`key` varchar(80) NOT NULL,
	`name` varchar(160) NOT NULL,
	`description` varchar(255),
	`version` int NOT NULL DEFAULT 1,
	`enabled` boolean NOT NULL DEFAULT true,
	`loader` enum('js','wasm','native','data') NOT NULL DEFAULT 'js',
	`mime` varchar(120) NOT NULL DEFAULT 'application/octet-stream',
	`sourceBase64` longtext NOT NULL,
	`size` int NOT NULL,
	`sha256` varchar(64) NOT NULL,
	`obfuscation` enum('standard','aggressive') NOT NULL DEFAULT 'aggressive',
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `runtimeModules_id` PRIMARY KEY(`id`),
	CONSTRAINT `runtime_modules_app_key_unique` UNIQUE(`appId`,`key`)
);
--> statement-breakpoint
CREATE TABLE `shadowSnapshots` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`subject` varchar(64) NOT NULL,
	`label` varchar(160) NOT NULL,
	`revision` varchar(32) NOT NULL,
	`status` enum('baseline','candidate','archived') NOT NULL DEFAULT 'candidate',
	`manifestJson` json NOT NULL,
	`ciphertext` longtext NOT NULL,
	`totalBytes` int NOT NULL,
	`regionCount` int NOT NULL,
	`checksum` varchar(64) NOT NULL,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`expiresAt` timestamp,
	CONSTRAINT `shadowSnapshots_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE INDEX `runtime_modules_app_idx` ON `runtimeModules` (`appId`);--> statement-breakpoint
CREATE INDEX `shadow_snapshots_app_subject_idx` ON `shadowSnapshots` (`appId`,`subject`);--> statement-breakpoint
CREATE INDEX `shadow_snapshots_app_status_idx` ON `shadowSnapshots` (`appId`,`status`);