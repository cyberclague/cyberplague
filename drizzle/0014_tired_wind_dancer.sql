CREATE TABLE `appPackagePins` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`platform` varchar(32) NOT NULL DEFAULT 'android',
	`packageName` varchar(255) NOT NULL,
	`apkCertSha256` varchar(64) NOT NULL,
	`active` boolean NOT NULL DEFAULT true,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `appPackagePins_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_package_pins_unique` UNIQUE(`appId`,`platform`,`packageName`)
);
--> statement-breakpoint
CREATE INDEX `app_package_pins_app_active_idx` ON `appPackagePins` (`appId`,`active`);