CREATE TABLE `appBinaries` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`platform` varchar(32) NOT NULL DEFAULT 'android',
	`packageName` varchar(255) NOT NULL,
	`apkCertSha256` varchar(64) NOT NULL,
	`apkSha256` varchar(64) NOT NULL,
	`versionCode` int,
	`versionName` varchar(64),
	`sizeBytes` int,
	`status` enum('active','revoked','superseded') NOT NULL DEFAULT 'active',
	`source` enum('upload','pin_migration','manual') NOT NULL DEFAULT 'upload',
	`registeredBy` varchar(120),
	`notes` varchar(512),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	`revokedAt` timestamp,
	`revokedReason` varchar(255),
	CONSTRAINT `appBinaries_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_binaries_app_apk_unique` UNIQUE(`appId`,`apkSha256`)
);
--> statement-breakpoint
ALTER TABLE `trustLeases` ADD COLUMN `binaryId` int;
--> statement-breakpoint
CREATE INDEX `app_binaries_app_package_status_idx` ON `appBinaries` (`appId`,`platform`,`packageName`,`status`);
--> statement-breakpoint
CREATE INDEX `app_binaries_app_cert_idx` ON `appBinaries` (`appId`,`apkCertSha256`);
--> statement-breakpoint
CREATE INDEX `trust_leases_binary_status_idx` ON `trustLeases` (`binaryId`,`status`);
