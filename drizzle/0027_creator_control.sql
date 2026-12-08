CREATE TABLE `creatorInstances` (
  `id` int AUTO_INCREMENT NOT NULL,
  `instanceId` varchar(96) NOT NULL,
  `accountId` varchar(120) NOT NULL,
  `realm` varchar(80) NOT NULL,
  `attestationHash` varchar(64) NOT NULL,
  `status` enum('active','revoked','suspended') NOT NULL DEFAULT 'active',
  `lastSeenAt` timestamp NOT NULL DEFAULT (now()),
  `createdAt` timestamp NOT NULL DEFAULT (now()),
  `updatedAt` timestamp NOT NULL DEFAULT (now()),
  CONSTRAINT `creator_instances_instance_unique` UNIQUE(`instanceId`),
  INDEX `creator_instances_account_realm_idx` (`accountId`,`realm`),
  INDEX `creator_instances_status_seen_idx` (`status`,`lastSeenAt`),
  PRIMARY KEY (`id`)
);
--> statement-breakpoint
CREATE TABLE `creatorSessions` (
  `id` int AUTO_INCREMENT NOT NULL,
  `sessionId` varchar(96) NOT NULL,
  `instanceId` varchar(96) NOT NULL,
  `accountId` varchar(120) NOT NULL,
  `realm` varchar(80) NOT NULL,
  `status` enum('active','expired','revoked') NOT NULL DEFAULT 'active',
  `expiresAt` timestamp NOT NULL,
  `lastHeartbeatAt` timestamp NOT NULL DEFAULT (now()),
  `createdAt` timestamp NOT NULL DEFAULT (now()),
  CONSTRAINT `creator_sessions_session_unique` UNIQUE(`sessionId`),
  INDEX `creator_sessions_instance_status_idx` (`instanceId`,`status`),
  INDEX `creator_sessions_expiry_idx` (`status`,`expiresAt`),
  PRIMARY KEY (`id`)
);
--> statement-breakpoint
CREATE TABLE `creatorCapabilityTokens` (
  `id` int AUTO_INCREMENT NOT NULL,
  `jtiHash` varchar(64) NOT NULL,
  `instanceId` varchar(96) NOT NULL,
  `accountId` varchar(120) NOT NULL,
  `realm` varchar(80) NOT NULL,
  `capabilitiesJson` json NOT NULL,
  `issuedAt` timestamp NOT NULL,
  `expiresAt` timestamp NOT NULL,
  `revokedAt` timestamp NULL,
  `createdAt` timestamp NOT NULL DEFAULT (now()),
  CONSTRAINT `creator_capability_tokens_jti_unique` UNIQUE(`jtiHash`),
  INDEX `creator_capability_tokens_instance_expiry_idx` (`instanceId`,`expiresAt`),
  INDEX `creator_capability_tokens_realm_revoked_idx` (`realm`,`revokedAt`),
  PRIMARY KEY (`id`)
);
--> statement-breakpoint
CREATE TABLE `creatorRevocations` (
  `id` int AUTO_INCREMENT NOT NULL,
  `subjectType` enum('instance','session','token') NOT NULL,
  `subjectHash` varchar(64) NOT NULL,
  `reason` varchar(255) NOT NULL,
  `revokedBy` varchar(120) NOT NULL,
  `createdAt` timestamp NOT NULL DEFAULT (now()),
  CONSTRAINT `creator_revocations_subject_unique` UNIQUE(`subjectType`,`subjectHash`),
  INDEX `creator_revocations_created_idx` (`createdAt`),
  PRIMARY KEY (`id`)
);
--> statement-breakpoint
CREATE TABLE `creatorControls` (
  `id` int AUTO_INCREMENT NOT NULL,
  `realm` varchar(80) NOT NULL,
  `registrationEnabled` boolean NOT NULL DEFAULT false,
  `heartbeatEnabled` boolean NOT NULL DEFAULT false,
  `issuanceEnabled` boolean NOT NULL DEFAULT false,
  `reason` varchar(255),
  `updatedBy` varchar(120) NOT NULL,
  `createdAt` timestamp NOT NULL DEFAULT (now()),
  `updatedAt` timestamp NOT NULL DEFAULT (now()),
  CONSTRAINT `creator_controls_realm_unique` UNIQUE(`realm`),
  INDEX `creator_controls_enabled_idx` (`registrationEnabled`,`heartbeatEnabled`,`issuanceEnabled`),
  PRIMARY KEY (`id`)
);
