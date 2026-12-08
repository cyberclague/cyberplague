CREATE TABLE `securityIncidents` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`incidentKey` varchar(128) NOT NULL,
	`triggerType` varchar(64) NOT NULL,
	`severity` enum('info','warning','critical') NOT NULL DEFAULT 'warning',
	`status` enum('open','contained','resolved') NOT NULL DEFAULT 'open',
	`subjectType` varchar(32),
	`subjectId` varchar(128),
	`ip` varchar(64),
	`summary` varchar(255) NOT NULL,
	`signalsJson` json,
	`actionsJson` json,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	`resolvedAt` timestamp,
	CONSTRAINT `securityIncidents_id` PRIMARY KEY(`id`),
	CONSTRAINT `security_incidents_key_unique` UNIQUE(`incidentKey`)
);
--> statement-breakpoint
CREATE TABLE `securityIpBlocks` (
	`id` int AUTO_INCREMENT NOT NULL,
	`ip` varchar(64) NOT NULL,
	`reason` varchar(255) NOT NULL,
	`incidentId` int,
	`status` enum('active','expired','removed') NOT NULL DEFAULT 'active',
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`expiresAt` timestamp NOT NULL,
	`removedAt` timestamp,
	CONSTRAINT `securityIpBlocks_id` PRIMARY KEY(`id`),
	CONSTRAINT `security_ip_blocks_ip_unique` UNIQUE(`ip`)
);
--> statement-breakpoint
CREATE INDEX `security_incidents_app_created_idx` ON `securityIncidents` (`appId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `security_incidents_status_idx` ON `securityIncidents` (`status`,`createdAt`);--> statement-breakpoint
CREATE INDEX `security_ip_blocks_status_expires_idx` ON `securityIpBlocks` (`status`,`expiresAt`);