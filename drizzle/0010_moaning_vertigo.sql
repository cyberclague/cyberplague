CREATE TABLE `appProtection` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`selfDestructEnabled` boolean NOT NULL DEFAULT false,
	`selfDestructMode` enum('quarantine','purge') NOT NULL DEFAULT 'quarantine',
	`selfDestructOnLicense` boolean NOT NULL DEFAULT false,
	`selfDestructGraceSec` int NOT NULL DEFAULT 300,
	`expectedBinarySha256` varchar(64),
	`expectedSignatureSha256` varchar(64),
	`memoryOnlyAssets` boolean NOT NULL DEFAULT true,
	`memoryOnlyMaxBytes` int NOT NULL DEFAULT 67108864,
	`endpointDiscovery` boolean NOT NULL DEFAULT true,
	`endpointTtlSec` int NOT NULL DEFAULT 300,
	`endpointKeyEpoch` int NOT NULL DEFAULT 1,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `appProtection_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_protection_app_unique` UNIQUE(`appId`)
);
