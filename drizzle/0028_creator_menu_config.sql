CREATE TABLE `creatorMenuConfigs` (
  `id` int AUTO_INCREMENT NOT NULL,
  `realm` varchar(80) NOT NULL,
  `version` int NOT NULL DEFAULT 1,
  `enabled` boolean NOT NULL DEFAULT false,
  `minAppVersion` varchar(32) NOT NULL,
  `itemsJson` json NOT NULL,
  `updatedBy` varchar(120) NOT NULL,
  `createdAt` timestamp NOT NULL DEFAULT (now()),
  `updatedAt` timestamp NOT NULL DEFAULT (now()),
  CONSTRAINT `creator_menu_configs_realm_unique` UNIQUE(`realm`),
  INDEX `creator_menu_configs_enabled_idx` (`enabled`,`realm`),
  PRIMARY KEY (`id`)
);
