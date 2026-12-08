CREATE TABLE `appTargetPackages` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`packageName` varchar(255) NOT NULL,
	`label` varchar(80) NOT NULL,
	`origin` enum('owned','external') NOT NULL DEFAULT 'owned',
	`status` enum('active','blocked') NOT NULL DEFAULT 'active',
	`ownershipNote` varchar(255),
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `appTargetPackages_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_target_packages_app_package_unique` UNIQUE(`appId`,`packageName`)
);
--> statement-breakpoint
CREATE INDEX `app_target_packages_app_status_idx` ON `appTargetPackages` (`appId`,`status`);--> statement-breakpoint
CREATE INDEX `app_target_packages_app_created_idx` ON `appTargetPackages` (`appId`,`createdAt`);