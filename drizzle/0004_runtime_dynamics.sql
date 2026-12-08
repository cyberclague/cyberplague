CREATE TABLE `appConstants` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`environment` enum('development','staging','production') NOT NULL DEFAULT 'production',
	`key` varchar(80) NOT NULL,
	`valueJson` json NOT NULL,
	`valueType` varchar(16) NOT NULL DEFAULT 'json',
	`description` varchar(255),
	`version` int NOT NULL DEFAULT 1,
	`enabled` boolean NOT NULL DEFAULT true,
	`updatedBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `appConstants_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_constants_app_env_key_unique` UNIQUE(`appId`,`environment`,`key`)
);
--> statement-breakpoint
CREATE TABLE `organicVariables` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`key` varchar(80) NOT NULL,
	`name` varchar(160) NOT NULL,
	`description` varchar(255),
	`baseValue` double NOT NULL,
	`minValue` double NOT NULL,
	`maxValue` double NOT NULL,
	`intensity` int NOT NULL DEFAULT 100,
	`distribution` enum('uniform','normal') NOT NULL DEFAULT 'uniform',
	`smoothing` int NOT NULL DEFAULT 0,
	`precision` int NOT NULL DEFAULT 2,
	`refreshSec` int NOT NULL DEFAULT 300,
	`version` int NOT NULL DEFAULT 1,
	`enabled` boolean NOT NULL DEFAULT true,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `organicVariables_id` PRIMARY KEY(`id`),
	CONSTRAINT `organic_variables_app_key_unique` UNIQUE(`appId`,`key`)
);
--> statement-breakpoint
CREATE TABLE `runtimeSecrets` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`key` varchar(80) NOT NULL,
	`name` varchar(160) NOT NULL,
	`description` varchar(255),
	`ciphertext` longtext NOT NULL,
	`version` int NOT NULL DEFAULT 1,
	`enabled` boolean NOT NULL DEFAULT true,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `runtimeSecrets_id` PRIMARY KEY(`id`),
	CONSTRAINT `runtime_secrets_app_key_unique` UNIQUE(`appId`,`key`)
);
--> statement-breakpoint
ALTER TABLE `appSecurity` ADD `vaultSalt` varchar(64);--> statement-breakpoint
CREATE INDEX `app_constants_app_env_idx` ON `appConstants` (`appId`,`environment`);--> statement-breakpoint
CREATE INDEX `organic_variables_app_idx` ON `organicVariables` (`appId`);--> statement-breakpoint
CREATE INDEX `runtime_secrets_app_idx` ON `runtimeSecrets` (`appId`);