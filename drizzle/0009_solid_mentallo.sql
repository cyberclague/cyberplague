CREATE TABLE `appIdentity` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`displayName` varchar(120) NOT NULL,
	`tagline` varchar(180),
	`description` text,
	`logoUrl` varchar(1024),
	`splashImageUrl` varchar(1024),
	`splashBackgroundColor` varchar(16) NOT NULL DEFAULT '#0B0F14',
	`splashTitle` varchar(120),
	`splashSubtitle` varchar(255),
	`supportUrl` varchar(1024),
	`websiteUrl` varchar(1024),
	`termsUrl` varchar(1024),
	`privacyUrl` varchar(1024),
	`version` int NOT NULL DEFAULT 1,
	`updatedBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `appIdentity_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_identity_app_unique` UNIQUE(`appId`)
);
--> statement-breakpoint
CREATE TABLE `licenseDevices` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`licenseId` int NOT NULL,
	`deviceHash` varchar(64) NOT NULL,
	`deviceLabel` varchar(160),
	`model` varchar(120),
	`manufacturer` varchar(120),
	`osVersion` varchar(80),
	`appVersion` varchar(40),
	`status` enum('active','blocked','revoked') NOT NULL DEFAULT 'active',
	`firstSeenAt` timestamp NOT NULL DEFAULT (now()),
	`lastSeenAt` timestamp NOT NULL DEFAULT (now()),
	`metadataJson` json,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `licenseDevices_id` PRIMARY KEY(`id`),
	CONSTRAINT `license_devices_license_hash_unique` UNIQUE(`licenseId`,`deviceHash`)
);
--> statement-breakpoint
CREATE TABLE `licenses` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`keyHash` varchar(64) NOT NULL,
	`keyCiphertext` text NOT NULL,
	`keyPreview` varchar(32) NOT NULL,
	`label` varchar(160) NOT NULL,
	`plan` varchar(40) NOT NULL DEFAULT 'standard',
	`durationDays` int,
	`maxDevices` int NOT NULL DEFAULT 1,
	`status` enum('active','blocked','revoked') NOT NULL DEFAULT 'active',
	`startsAt` timestamp NOT NULL DEFAULT (now()),
	`expiresAt` timestamp,
	`lastUsedAt` timestamp,
	`createdBy` varchar(120),
	`notes` varchar(255),
	`metadataJson` json,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `licenses_id` PRIMARY KEY(`id`),
	CONSTRAINT `licenses_key_hash_unique` UNIQUE(`keyHash`)
);
--> statement-breakpoint
ALTER TABLE `appSecurity` ADD `latestAppVersion` varchar(40);--> statement-breakpoint
ALTER TABLE `appSecurity` ADD `updateUrl` varchar(1024);--> statement-breakpoint
ALTER TABLE `appSecurity` ADD `updateTitle` varchar(160) DEFAULT 'Atualização disponível' NOT NULL;--> statement-breakpoint
ALTER TABLE `appSecurity` ADD `updateMessage` varchar(255) DEFAULT 'Uma nova versão está disponível. Atualize para continuar.' NOT NULL;--> statement-breakpoint
ALTER TABLE `appSecurity` ADD `updateButtonLabel` varchar(64) DEFAULT 'Atualizar agora' NOT NULL;--> statement-breakpoint
ALTER TABLE `appSecurity` ADD `updateSplashImageUrl` varchar(1024);--> statement-breakpoint
ALTER TABLE `appSecurity` ADD `updatePublishedAt` timestamp;--> statement-breakpoint
ALTER TABLE `appSecurity` ADD `licenseRequired` boolean DEFAULT false NOT NULL;--> statement-breakpoint
CREATE INDEX `license_devices_license_idx` ON `licenseDevices` (`licenseId`);--> statement-breakpoint
CREATE INDEX `license_devices_app_idx` ON `licenseDevices` (`appId`);--> statement-breakpoint
CREATE INDEX `license_devices_status_idx` ON `licenseDevices` (`status`);--> statement-breakpoint
CREATE INDEX `licenses_app_idx` ON `licenses` (`appId`);--> statement-breakpoint
CREATE INDEX `licenses_status_idx` ON `licenses` (`status`);--> statement-breakpoint
CREATE INDEX `licenses_expires_idx` ON `licenses` (`expiresAt`);